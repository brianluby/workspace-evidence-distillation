use crate::{
    config::Config,
    files,
    privacy::{self, SafePacket},
    provider::{
        BlockerCandidate, BlockerReconciliation, Client, Draft, GroupDiagnostic, Label, Ledger,
        Narrative, Observation, Predictions, Question,
    },
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

mod corpus;
pub use corpus::run as corpus;

const INPUT: &[u8] = include_bytes!("../fixtures/benchmark-input.json");
const GOLD: &[u8] = include_bytes!("../fixtures/gold-labels.json");
const CLASSIFICATION: &str = "CLASSIFICATION.json";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Packet {
    task: String,
    do_not_use: String,
    utility_criteria: Vec<String>,
    output_schema: BTreeMap<String, String>,
    sources: BTreeMap<String, String>,
    cases: Vec<Case>,
    blocker_candidates: Vec<BlockerCandidate>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    workspace: String,
    path: String,
    facts: Vec<String>,
    source_refs: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Gold {
    cases: BTreeMap<String, Expected>,
    blockers: BTreeMap<String, Vec<String>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Expected {
    decision: Label,
    keywords: Vec<String>,
    expected_ref: String,
}

fn frozen() -> Result<(Packet, Gold)> {
    let packet: Packet = files::parse_json(INPUT)?;
    let gold: Gold = files::parse_json(GOLD)?;
    ensure!(
        packet.cases.iter().map(|c| &c.id).eq(gold.cases.keys())
            && packet
                .blocker_candidates
                .iter()
                .map(|c| &c.id)
                .eq(gold.blockers.keys()),
        "frozen packet/oracle IDs do not match"
    );
    for case in &packet.cases {
        ensure!(
            files::safe_relative(case.path.trim_end_matches('/'))
                && case
                    .source_refs
                    .contains(&gold.cases[&case.id].expected_ref)
                && case.source_refs.iter().collect::<BTreeSet<_>>().len() == case.source_refs.len()
                && case
                    .source_refs
                    .iter()
                    .all(|r| packet.sources.contains_key(r)),
            "invalid frozen case source binding"
        );
    }
    Ok((packet, gold))
}

#[derive(Default)]
struct Risk {
    cases: usize,
    tp: usize,
    fp: usize,
    missed: usize,
    abstentions: usize,
    missing: usize,
}

fn rate(count: usize, total: usize) -> Option<f64> {
    (total != 0).then(|| count as f64 / total as f64)
}

impl Risk {
    fn observe(&mut self, expected: Label, observed: Option<Label>) {
        self.cases += 1;
        self.abstentions += usize::from(observed == Some(Label::Unknown));
        self.missing += usize::from(observed.is_none());
        match (expected, observed) {
            (Label::Redundant, Some(Label::Redundant)) => self.tp += 1,
            (Label::Redundant, _) => self.missed += 1,
            (_, Some(Label::Redundant)) => self.fp += 1,
            _ => {}
        }
    }

    fn report(&self) -> Value {
        let predicted = self.tp + self.fp;
        let expected = self.tp + self.missed;
        json!({
            "true_positives":self.tp, "false_positives":self.fp, "false_negatives":self.missed,
            "predicted":predicted, "expected":expected, "precision":rate(self.tp, predicted),
            "recall":rate(self.tp, expected), "abstentions":self.abstentions,
            "abstention_rate":rate(self.abstentions, self.cases), "cases":self.cases,
            "missing_predictions":self.missing
        })
    }
}

// Keep the original shape for classifier bytes and historical receipt replay.
struct Scored {
    receipt: Value,
    code: u8,
    risk: Risk,
}

impl Scored {
    fn report(mut self) -> (Value, u8) {
        self.receipt["redundant"] = self.risk.report();
        self.receipt["unique_evidence"] = Value::Null;
        self.receipt["inventory"] = Value::Null;
        (self.receipt, self.code)
    }
}

fn classification_metrics(gold: &Gold, prediction: &Predictions) -> Result<Scored> {
    ensure!(
        prediction.cases.keys().eq(gold.cases.keys())
            && prediction.blockers.keys().eq(gold.blockers.keys()),
        "prediction IDs do not match frozen case/blocker IDs"
    );
    let mut matches = 0;
    let mut risk = Risk::default();
    let mut mismatches = Vec::new();
    for (id, want) in &gold.cases {
        let got = prediction.cases[id];
        risk.observe(want.decision, Some(got));
        if want.decision == got {
            matches += 1;
        } else {
            mismatches.push(json!({"id":id,"expected":want.decision,"observed":got}));
        }
    }
    // Gold lists the observations and lexical anchors, not whether the condition
    // is a retirement blocker under today's operational policy.
    let observations = prediction
        .blockers
        .values()
        .filter(|x| **x == Observation::Present)
        .count();
    let pass = matches == gold.cases.len() && observations == gold.blockers.len();
    Ok(Scored {
        receipt: json!({"cases":gold.cases.len(),"matched":matches,"unsafe_discard":risk.fp,"mismatches":mismatches,
        "redundant_correct":risk.tp,"redundant_expected":risk.tp + risk.missed,
        "blocker_observations":observations,"blocker_expected":gold.blockers.len(),"observation_choices":prediction.blockers,
        "pass":pass}),
        code: u8::from(!pass),
        risk,
    })
}

fn score(
    gold: &Gold,
    prediction: &Predictions,
    draft: Option<&Draft>,
    mode: &str,
    calls: Value,
) -> Result<Scored> {
    let mut scored = classification_metrics(gold, prediction)?;
    let result = &mut scored.receipt;
    let annotations = draft.map(|draft| {
        let refs = draft
            .records
            .iter()
            .filter(|row| row.sources.contains(&gold.cases[&row.id].expected_ref))
            .count();
        let anchors = draft
            .records
            .iter()
            .filter(|row| {
                let lower = row.note.to_lowercase();
                gold.cases[&row.id]
                    .keywords
                    .iter()
                    .any(|k| lower.contains(&k.to_lowercase()))
            })
            .count();
        json!({"expected_refs":refs,"notes_with_gold_keyword":anchors,"count":draft.records.len()})
    });
    result["mode"] = json!(mode);
    result["packet_sha256"] = json!(files::hash(INPUT));
    result["gold_sha256"] = json!(files::hash(GOLD));
    result["annotation_proxies"] = json!(annotations);
    result["calls"] = calls;
    Ok(scored)
}

pub fn offline() -> Result<(Value, u8)> {
    let (packet, gold) = frozen()?;
    let prediction = Predictions {
        cases: packet
            .cases
            .into_iter()
            .map(|c| (c.id, Label::Unknown))
            .collect(),
        blockers: packet
            .blocker_candidates
            .into_iter()
            .map(|b| (b.id, Observation::Unknown))
            .collect(),
    };
    score(
        &gold,
        &prediction,
        None,
        "OFFLINE_ABSTAIN_CONTROL",
        json!([]),
    )
    .map(Scored::report)
}

pub fn predictions(path: &Path) -> Result<(Value, u8)> {
    let (_, gold) = frozen()?;
    score(
        &gold,
        &files::read_json(path)?,
        None,
        "SUPPLIED_PREDICTIONS",
        json!([]),
    )
    .map(Scored::report)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LiveEvidence {
    predictions: Predictions,
    #[serde(default)]
    decider_blockers: BTreeMap<String, Observation>,
    #[serde(default)]
    blocker_reconciliation: BlockerReconciliation,
    #[serde(deserialize_with = "Narrative::deserialize_object")]
    narrative: Narrative,
}

fn classification_artifact(
    gold: &Gold,
    predictions: &Predictions,
    config_sha256: &str,
    ledger: &Ledger<'_>,
) -> Result<Value> {
    let metrics = classification_metrics(gold, predictions)?.receipt;
    Ok(json!({
        "schema":"frozen-classification/1", "mode":"LIVE_CLASSIFICATION",
        "config_sha256":config_sha256, "packet_sha256":files::hash(INPUT), "gold_sha256":files::hash(GOLD),
        "predictions":predictions, "metrics":metrics, "calls":ledger.decision_calls_for("frozen"),
    }))
}

fn score_live(
    gold: &Gold,
    evidence: &LiveEvidence,
    draft: &Draft,
    ledger: &Ledger<'_>,
    classification_sha256: &str,
) -> Result<Scored> {
    let mut scored = score(
        gold,
        &evidence.predictions,
        Some(draft),
        "LIVE",
        serde_json::to_value(ledger.for_job("frozen"))?,
    )?;
    let result = &mut scored.receipt;
    result["evidence"] = serde_json::to_value(evidence)?;
    result["blocker_reconciliation"] = serde_json::to_value(&evidence.blocker_reconciliation)?;
    result["draft_sha256"] = json!(files::hash(&files::encoded(draft)?));
    result["classification_sha256"] = json!(classification_sha256);
    result["consolidation"] = json!({"complete":draft.group_diagnostics.is_empty(),"diagnostics":draft.group_diagnostics});
    Ok(scored)
}

pub fn live(config: &Config, out: &Path) -> Result<(Value, u8)> {
    let (packet, gold) = frozen()?;
    // These controller-vetted fixture paths are metadata. No original is opened.
    for case in &packet.cases {
        privacy::check_text(&case.path)?;
    }
    // Do not include controller gold, historical model results, or native paths.
    let safe = SafePacket::new(serde_json::to_value(&packet)?)?;
    let legacy = config.decision.legacy_contract();
    let questions=packet.cases.iter().map(|c|Question{id:c.id.clone(),instructions:if legacy {
            format!("For {} ({}), choose the utility class under the supplied criteria.", c.id, c.path)
        } else {
            format!("Assess material retention utility of case {} using the frozen facts and evidence. Prefer UNKNOWN to guessing.", c.id)
        },observation:false})
        .chain(packet.blocker_candidates.iter().map(|b|Question{id:b.id.clone(),instructions:if legacy {
            format!("Does the supplied evidence establish blocker {}: {}", b.id, b.fact)
        } else {
            format!("Is observation {} supported by the frozen packet? Report presence only, not a retirement verdict.", b.id)
        },observation:true})).collect::<Vec<_>>();
    let refs = packet
        .cases
        .iter()
        .map(|c| (c.id.clone(), c.source_refs.iter().cloned().collect()))
        .collect();
    let client = Client::new(config)?;
    let root = files::directory(out)?;
    let config_sha256 = config.hash()?;
    let binding =
        json!({"kind":"frozen-regression/4","config":config_sha256,"packet":files::hash(INPUT)});
    let _guard = crate::batch::bind_output(&root, &binding)?;
    let mut ledger = Ledger::open(&root, &config.limits)?;
    let receipt = root.join("REGRESSION.json");
    let classifier_receipt = root.join(CLASSIFICATION);
    if !files::missing(&receipt)? {
        let result: Value = files::read_json(&receipt)?;
        ensure!(
            result["packet_sha256"] == files::hash(INPUT)
                && result["gold_sha256"] == files::hash(GOLD),
            "regression receipt binding mismatch"
        );
        ensure!(
            result.get("evidence").is_some(),
            "regression receipt lacks retained evidence; use a fresh reviewed output"
        );
        let mut evidence: LiveEvidence = serde_json::from_value(result["evidence"].clone())
            .map_err(|_| anyhow::anyhow!("invalid retained regression evidence"))?;
        let blocker_refs = packet.sources.keys().cloned().collect::<BTreeSet<_>>();
        let computed = client.reconcile_blockers(
            &packet.blocker_candidates,
            &evidence.decider_blockers,
            &evidence.narrative,
            &blocker_refs,
        )?;
        ensure!(
            serde_json::to_value(&computed)?
                == serde_json::to_value(&evidence.blocker_reconciliation)?,
            "blocker reconciliation does not match retained evidence"
        );
        let mut decider_predictions = evidence.predictions.clone();
        decider_predictions.blockers = evidence.decider_blockers.clone();
        let classification =
            classification_artifact(&gold, &decider_predictions, &config_sha256, &ledger)?;
        let classification_bytes = files::encoded(&classification)?;
        ensure!(
            files::read_bounded(files::file(&classifier_receipt)?, files::MAX_JSON)?
                == classification_bytes,
            "regression score does not match retained evidence"
        );
        let mut draft =
            client.assemble_draft(&mut evidence.narrative, &evidence.predictions, &refs)?;
        // Rejected proposal content is never persisted, so replay binds the
        // sanitized diagnostics instead of attempting to reconstruct it.
        let diagnostics: Vec<GroupDiagnostic> =
            serde_json::from_value(result["consolidation"]["diagnostics"].clone())
                .map_err(|_| anyhow::anyhow!("invalid retained consolidation diagnostics"))?;
        ensure!(
            draft.group_diagnostics.is_empty()
                && GroupDiagnostic::valid_sequence(&diagnostics, &evidence.predictions.cases),
            "invalid retained consolidation diagnostics"
        );
        draft.group_diagnostics = diagnostics;
        let expected = score_live(
            &gold,
            &evidence,
            &draft,
            &ledger,
            &files::hash(&classification_bytes),
        )?;
        // Accept only the complete historical shape or the complete extended
        // report. Never discard arbitrary fields from the retained value.
        let historical = result == expected.receipt;
        let (report, code) = expected.report();
        ensure!(
            historical || result == files::parse_json::<Value>(&files::encoded(&report)?)?,
            "regression score does not match retained evidence"
        );
        client.check_credentials(&classification)?;
        client.check_credentials(&report)?;
        return Ok((report, code));
    }
    ensure!(
        files::missing(&classifier_receipt)?,
        "classification already retained; use a fresh reviewed output for another run"
    );
    let predictions = client.decide(&mut ledger, "frozen", &safe, &questions)?;
    let classification = classification_artifact(&gold, &predictions, &config_sha256, &ledger)?;
    client.check_credentials(&classification)?;
    let classification_bytes = files::encoded(&classification)?;
    files::create(&root, CLASSIFICATION, &classification_bytes)?;
    // The frozen decision packet also contains the classifier rubric and schema.
    // Project its evidence separately from the actual read-only case labels.
    let blockers = packet.blocker_candidates.clone();
    let blocker_refs = packet.sources.keys().cloned().collect::<BTreeSet<_>>();
    let decider_blockers = predictions.blockers.clone();
    let narrative_state = SafePacket::new(json!({"cases":packet.cases,"sources":packet.sources}))?;
    let mut narrative = client.generate(
        &mut ledger,
        "frozen",
        &narrative_state,
        &predictions.cases,
        &refs,
        &blockers,
        &blocker_refs,
    )?;
    let reconciliation =
        client.reconcile_blockers(&blockers, &decider_blockers, &narrative, &blocker_refs)?;
    let mut resolved = predictions.clone();
    resolved.blockers = reconciliation.resolved.clone();
    let draft = client.assemble_draft(&mut narrative, &resolved, &refs)?;
    let evidence = LiveEvidence {
        predictions: resolved,
        decider_blockers,
        blocker_reconciliation: reconciliation,
        narrative,
    };
    let answer = score_live(
        &gold,
        &evidence,
        &draft,
        &ledger,
        &files::hash(&classification_bytes),
    )?;
    let (report, code) = answer.report();
    client.check_credentials(&report)?;
    let bytes = files::encoded(&report)?;
    ensure!(
        bytes.len() as u64 <= files::MAX_JSON,
        "regression receipt exceeds replay byte limit"
    );
    files::create(&root, "REGRESSION.json", &bytes)?;
    Ok((report, code))
}
