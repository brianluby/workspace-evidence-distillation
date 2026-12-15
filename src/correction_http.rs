//! The production batch/regression paths, with endpoints and credentials replaced
//! only in the test binary. All HTTP requests terminate on literal IPv4 loopback.
use super::*;
use std::{
    cell::RefCell,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

const DEC_KEY: &str = r"SYNTHETIC_KEY_A\PART";
const GEN_KEY: &str = "SYNTHETIC_KEY_B";
struct Routes {
    base: String,
}
thread_local! { static ROUTES: RefCell<Option<Routes>> = const { RefCell::new(None) }; }

pub(in crate::provider) fn fixture_routes(mut d: Route, mut g: Route) -> (Route, Route) {
    ROUTES.with_borrow(|r| {
        let r = r
            .as_ref()
            .expect("fixture Client::new must not reach external endpoints");
        d.endpoint = format!("{}/decisions", r.base);
        g.endpoint = format!("{}/chat/completions", r.base);
    });
    (d, g)
}

pub(in crate::provider) fn fixture_key(name: &str) -> Option<String> {
    ROUTES.with_borrow(|r| {
        r.as_ref().map(|_| match name {
            "OPENROUTER_API_KEY" | "SUBQ_API_KEY" => DEC_KEY.into(),
            "DISTILL_SYNTHETIC_CHAT_KEY" => GEN_KEY.into(),
            _ => panic!("unexpected fixture key name"),
        })
    })
}

struct Lab(PathBuf);
impl Lab {
    fn new() -> Self {
        static ID: AtomicUsize = AtomicUsize::new(0);
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".test-output");
        fs::create_dir_all(&base).unwrap();
        let root = base.join(format!(
            "correction-http-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
    fn dir(&self, name: &str) -> PathBuf {
        let p = self.0.join(name);
        fs::create_dir(&p).unwrap();
        p
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

struct Mock {
    stop: Arc<AtomicBool>,
    response_bytes: Arc<AtomicUsize>,
    worker: Option<thread::JoinHandle<Vec<(String, Value)>>>,
}
impl Mock {
    fn start(decision_cost: Option<f64>, chat_cost: Option<f64>, wrong: bool) -> Self {
        Self::with_note(decision_cost, chat_cost, wrong, "Generic annotation.")
    }

    fn with_note(
        decision_cost: Option<f64>,
        chat_cost: Option<f64>,
        wrong: bool,
        first_note: &'static str,
    ) -> Self {
        Self::with_reply(
            decision_cost,
            chat_cost,
            wrong,
            move |input| json!({"records":narrative_records(input, first_note),"groups":[]}),
        )
    }

    fn with_reply(
        decision_cost: Option<f64>,
        chat_cost: Option<f64>,
        wrong: bool,
        reply: impl Fn(&Value) -> Value + Send + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        ROUTES.with_borrow_mut(|r| {
            assert!(r.is_none());
            *r = Some(Routes {
                base: format!("http://{}", listener.local_addr().unwrap()),
            });
        });
        let stop = Arc::new(AtomicBool::new(false));
        let done = stop.clone();
        let response_bytes = Arc::new(AtomicUsize::new(0));
        let measured = Arc::clone(&response_bytes);
        let worker = thread::spawn(move || {
            let gold: Value =
                serde_json::from_slice(include_bytes!("../fixtures/gold-labels.json")).unwrap();
            let mut seen = Vec::new();
            while !done.load(Ordering::Acquire) {
                let mut socket = match listener.accept() {
                    Ok((socket, _)) => socket,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(e) => panic!("fixture accept: {e}"),
                };
                let (path, body) = read_request(&mut socket);
                let decision = path.contains("/decisions");
                let mut response = if decision {
                    let cases = body["questions"]
                        .as_object()
                        .unwrap()
                        .iter()
                        .map(|(id, question)| {
                            if question["type"] == "noul" {
                                return (id.clone(), json!({"type":"noul","noul":0.9}));
                            }
                            let upper = id.to_ascii_uppercase();
                            let choice = if upper.starts_with('B') {
                                "PRESENT"
                            } else if wrong && upper == "C01" {
                                "REDUNDANT"
                            } else {
                                gold["cases"][&upper]["decision"]
                                    .as_str()
                                    .unwrap_or("RETAIN")
                            };
                            (id.clone(), json!({"type":"choice","choice":choice}))
                        })
                        .collect::<BTreeMap<_, _>>();
                    json!({"answers":cases})
                } else if body["model"] == "fixture-xl" {
                    let report = json!({"dependency_chains":[],"audit_findings":[]});
                    json!({"choices":[{"finish_reason":"stop","message":{"content":report.to_string()}}]})
                } else {
                    let input: Value =
                        serde_json::from_str(body["messages"][1]["content"].as_str().unwrap())
                            .unwrap();
                    json!({"choices":[{"finish_reason":"stop","message":{"content":reply(&input).to_string()}}]})
                };
                if let Some(cost) = if decision { decision_cost } else { chat_cost } {
                    response["usage"] = json!({"cost":cost});
                }
                seen.push((path, body));
                let response = response.to_string();
                if !decision {
                    measured.store(response.len(), Ordering::Relaxed);
                }
                write!(socket, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{response}", response.len()).unwrap();
            }
            seen
        });
        Self {
            stop,
            response_bytes,
            worker: Some(worker),
        }
    }
    fn finish(&mut self) -> Vec<(String, Value)> {
        self.stop.store(true, Ordering::Release);
        ROUTES.with_borrow_mut(|r| *r = None);
        self.worker.take().unwrap().join().unwrap()
    }
}
impl Drop for Mock {
    fn drop(&mut self) {
        if self.worker.is_some() {
            self.finish();
        }
    }
}

fn batch_with_line(
    root: &Path,
    line: &str,
    decision: Value,
    generation: Value,
) -> (Result<Value>, PathBuf) {
    let src = root.join("source");
    let out = root.join("out");
    fs::create_dir(&src).unwrap();
    fs::create_dir(&out).unwrap();
    let content = format!("{line}\n");
    fs::write(src.join("review.md"), &content).unwrap();
    let id = crate::inventory::root_id(&files::directory(&src).unwrap());
    let cfg: Config = serde_json::from_value(json!({
        "decision":decision, "generation":generation, "limits":{"max_spend_microusd":1000},
        "workspaces":{(id):{"share":{"review.md":{"sha256":files::hash(content.as_bytes()),"excerpt":line}}}}
    })).unwrap();
    (
        crate::batch::run(&cfg, &out, &[src.to_str().unwrap().into()], false),
        out,
    )
}
fn fixture_chat() -> Value {
    json!({"backend":"compatible","base_url":"https://127.0.0.1:443/v1","key_env":"DISTILL_SYNTHETIC_CHAT_KEY","model":"fixture"})
}

const XL_TEXT: &str = "admitted café\r\nsecond line\n";

fn xl_fixture(lab: &Lab) -> (Mock, Config, PathBuf, [String; 2]) {
    let mock = Mock::start(None, Some(0.0), false);
    let base = ROUTES.with_borrow(|r| r.as_ref().unwrap().base.clone());
    let selected = lab.dir("selected");
    let other = lab.dir("other");
    fs::write(selected.join("review.md"), XL_TEXT).unwrap();
    fs::write(selected.join("omitted.md"), "omitted evidence").unwrap();
    fs::write(other.join("other.md"), "other evidence").unwrap();
    let id = |root: &Path| crate::inventory::root_id(&files::directory(root).unwrap());
    let config = json!({
        "analysis":{"generation":{"backend":"compatible","base_url":base,"model":"fixture-xl"}},
        "workspaces":{
            (id(&selected)):{"analysis_include":["review.md"],
                "reported_findings":["local finding", "api_key=synthetic-selected"],
                "operational_blockers":["local blocker"]},
            (id(&other)):{"reported_findings":["api_key=synthetic-unselected"],
                "operational_blockers":["other blocker"]}
        }
    });
    let path = lab.0.join("config.json");
    fs::write(&path, config.to_string()).unwrap();
    let paths = [selected, other].map(|p| p.to_str().unwrap().to_owned());
    (mock, Config::load(&path).unwrap(), lab.dir("out"), paths)
}

#[test]
fn xl_request_contains_only_explicit_evidence_and_no_workspace_notes() {
    let lab = Lab::new();
    let (mut mock, cfg, out, paths) = xl_fixture(&lab);
    let result = crate::batch::run(&cfg, &out, &paths, false).unwrap();
    assert_eq!(result["workspaces"].as_array().unwrap().len(), 2);
    let report: Value = files::read_json(&out.join("ANALYSIS.json")).unwrap();
    assert_eq!(report["advisory_only"], true);
    assert_eq!(report["corpus"].as_object().unwrap().len(), 2);
    let requests = mock.finish();
    assert_eq!(requests.len(), 1);
    let body = &requests[0].1;
    assert_eq!(body["model"], "fixture-xl");
    let prompt = body["messages"][1]["content"].as_str().unwrap();
    assert_eq!(prompt.matches("<evidence_doc nonce=").count(), 1);
    let id = crate::inventory::root_id(&files::directory(Path::new(&paths[0])).unwrap());
    assert!(prompt.contains(&format!(
        "workspace=\"{id}\" path=\"review.md\" sha256=\"{}\" bytes=\"{}\">\nL0001: admitted café\nL0002: second line\n</evidence_doc>",
        files::hash(XL_TEXT.as_bytes()),
        XL_TEXT.len()
    )));
    let wire = body.to_string();
    for withheld in [
        "synthetic-unselected",
        "synthetic-selected",
        "local finding",
        "local blocker",
        "other blocker",
        "omitted evidence",
        "other evidence",
        "omitted.md",
        "other.md",
    ] {
        assert!(!wire.contains(withheld), "unapproved XL request data");
    }
}

fn reset_xl_hooks() {
    crate::batch::BEFORE_XL_INVENTORY.set(None);
    crate::batch::BEFORE_XL_READ.set(None);
}

fn assert_xl_refused(expected: &str) {
    let lab = Lab::new();
    let (mut mock, cfg, out, paths) = xl_fixture(&lab);
    let result = crate::batch::run(&cfg, &out, &paths, false);
    assert!(mock.finish().is_empty(), "unexpected XL dispatch");
    assert_eq!(fs::read_dir(out.join(".calls")).unwrap().count(), 0);
    assert_eq!(fs::read_dir(out.join(".receipts")).unwrap().count(), 2);
    assert!(!out.join("ANALYSIS.json").exists());
    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains(expected), "{error}");
    assert!(!error.contains("mutated") && !error.contains(".md"));
    assert!(!error.contains("selected"), "{error}");
    assert!(!error.contains(env!("CARGO_MANIFEST_DIR")), "{error}");
}

#[test]
fn xl_refuses_same_length_mutation_before_reservation() {
    reset_xl_hooks();
    crate::batch::BEFORE_XL_READ.set(Some(|root| {
        let changed = XL_TEXT.replace("admitted", "mutated!");
        assert_eq!(changed.len(), XL_TEXT.len());
        fs::write(root.join("review.md"), changed).unwrap();
    }));
    assert_xl_refused("analysis inclusion changed");
}

#[test]
fn xl_refuses_length_change_before_reservation() {
    reset_xl_hooks();
    crate::batch::BEFORE_XL_READ.set(Some(|root| {
        fs::write(root.join("review.md"), "mutated").unwrap();
    }));
    assert_xl_refused("analysis inclusion changed");
}

#[test]
fn xl_refuses_snapshot_drift_even_if_included_document_is_unchanged() {
    reset_xl_hooks();
    crate::batch::BEFORE_XL_INVENTORY.set(Some(|root| {
        fs::write(root.join("omitted.md"), "mutated evidence").unwrap();
    }));
    assert_xl_refused("analysis workspace snapshot changed");
}

#[test]
fn xl_resume_refuses_changed_document_without_spending_again() {
    let lab = Lab::new();
    let (mut mock, cfg, out, paths) = xl_fixture(&lab);
    crate::batch::run(&cfg, &out, &paths, false).unwrap();
    let report = fs::read(out.join("ANALYSIS.json")).unwrap();
    crate::batch::run(&cfg, &out, &paths, false).unwrap();
    fs::write(Path::new(&paths[0]).join("review.md"), "mutated").unwrap();
    let err = crate::batch::run(&cfg, &out, &paths, false).unwrap_err();
    assert!(
        err.to_string()
            .contains("completed workspace snapshot changed")
    );
    assert_eq!(mock.finish().len(), 1);
    assert_eq!(fs::read_dir(out.join(".calls")).unwrap().count(), 2);
    assert_eq!(fs::read(out.join("ANALYSIS.json")).unwrap(), report);
}

#[test]
fn credential_isolation_at_batch_boundary() {
    let lab = Lab::new();
    let mut runs = Vec::new();
    for (i, line) in ["Approved utility evidence.", GEN_KEY, DEC_KEY]
        .into_iter()
        .enumerate()
    {
        let root = lab.dir(&i.to_string());
        let mut mock = Mock::start(Some(0.0), Some(0.0), false);
        let (result, out) =
            batch_with_line(&root, line, json!({"backend":"openrouter"}), fixture_chat());
        let seen = mock.finish();
        let excerpt = seen.first().map(|(_, body)| {
            let state: Value = serde_json::from_str(body["state"].as_str().unwrap()).unwrap();
            state["cases"][0]["excerpt"].as_str().unwrap().to_owned()
        });
        let attempts = fs::read_dir(out.join(".calls")).map_or(0, |d| d.count());
        runs.push((result, seen.len(), excerpt, attempts));
    }
    assert!(runs[0].0.is_ok());
    assert_eq!(runs[0].1, 2);
    assert_eq!(runs[0].2.as_deref(), Some("Approved utility evidence."));
    assert_eq!(runs[0].3, 4);
    let observations = runs[1..]
        .iter()
        .zip([GEN_KEY, DEC_KEY])
        .map(|((r, req, excerpt, journal), key)| {
            (
                r.as_ref()
                    .err()
                    .is_some_and(|e| e.to_string().contains("credential withheld")),
                *req,
                excerpt.as_deref() == Some(key),
                *journal,
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        observations,
        [(true, 0, false, 0); 2],
        "(redaction denial, received HTTP requests, literal secret in decoded decision state, journal entries)"
    );
}

#[test]
fn paid_routes_admit_explicit_ceilings_and_fence_over_charges() {
    let lab = Lab::new();
    let mut results = Vec::new();
    for (i, (decision, generation, cost_dec, cost_chat)) in [
        (json!({"backend":"openrouter"}), fixture_chat(), Some(0.0), None),
        (json!({"backend":"subq","max_call_microusd":1000}), fixture_chat(), Some(0.002), None),
        (json!({"backend":"subq","max_call_microusd":1000}), fixture_chat(), None, None),
        (json!({"backend":"openrouter"}), json!({"backend":"compatible","base_url":"https://fixture.invalid/v1","model":"fixture","max_call_microusd":1000}), Some(0.0), Some(0.002)),
    ].into_iter().enumerate() {
        let root = lab.dir(&i.to_string());
        let mut mock = Mock::start(cost_dec, cost_chat, false);
        let (result, out) = batch_with_line(&root, "Approved utility evidence.", decision, generation);
        let seen = mock.finish();
        let disk = if out.join(".calls").is_dir() {
            let mut rows = Vec::new();
            for index in 0..seen.len() {
                rows.push(files::read_json::<Value>(&out.join(".calls").join(format!("{index:03}.done.json"))).unwrap());
            }
            rows
        } else { Vec::new() };
        results.push((result, seen.len(), disk));
    }
    assert!(results[0].0.is_ok());
    assert_eq!(results[0].1, 2);
    assert_eq!(results[0].2[1]["cost_status"], "UNKNOWN");
    let evidence = results[1..]
        .iter()
        .map(|(result, count, rows)| {
            let status = rows
                .last()
                .map(|r| (r["cost_status"].clone(), r["cost_usd"].clone()));
            (
                result
                    .as_ref()
                    .err()
                    .is_some_and(|e| e.to_string().contains("exceeds declared ceiling")),
                *count,
                status,
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        evidence,
        [
            (true, 1, Some((json!("REPORTED"), json!(0.002)))),
            (false, 2, Some((json!("UNKNOWN"), Value::Null))),
            (true, 2, Some((json!("REPORTED"), json!(0.002)))),
        ],
        "(over-ceiling fence, actual dispatch count, terminal cost fields)"
    );
}

#[test]
fn failed_live_regression_replay_cannot_promote_pass_bit() {
    let lab = Lab::new();
    let fail = lab.dir("fail");
    let good = lab.dir("matched");
    let config = Config::default();
    let mut wrong = Mock::start(Some(0.0), Some(0.0), true);
    let (before, code) = crate::regression::live(&config, &fail).unwrap();
    assert_eq!(code, 1);
    assert_eq!(before["matched"], 27);
    assert_eq!(wrong.finish().len(), 2);
    let mut control = Mock::start(Some(0.0), Some(0.0), false);
    let (match_result, code) = crate::regression::live(&config, &good).unwrap();
    assert_eq!(code, 0);
    assert_eq!(
        match_result["annotation_proxies"]["notes_with_gold_keyword"], 0,
        "keyword proxy is not a qualification gate"
    );
    assert_eq!(control.finish().len(), 2);
    let mut replay = Mock::start(None, None, false);
    assert_eq!(crate::regression::live(&config, &fail).unwrap().1, 1);
    assert_eq!(crate::regression::live(&config, &good).unwrap().1, 0);
    let receipt = fail.join("REGRESSION.json");
    let mut row: Value = files::read_json(&receipt).unwrap();
    assert_eq!(before["redundant"]["cases"], 28);
    assert_eq!(match_result["redundant"]["precision"], 1.0);
    assert_eq!(row, before);
    let mut changed = row.clone();
    changed["redundant"]["false_positives"] = 99.into();
    fs::write(&receipt, files::encoded(&changed).unwrap()).unwrap();
    assert!(crate::regression::live(&config, &fail).is_err());
    // Prior runs have exactly the old fields and the same classification binding.
    for key in ["redundant", "inventory", "unique_evidence"] {
        row.as_object_mut().unwrap().remove(key).unwrap();
    }
    let historical = files::encoded(&row).unwrap();
    fs::write(&receipt, &historical).unwrap();
    assert_eq!(
        crate::regression::live(&config, &fail).unwrap(),
        (before, 1)
    );
    assert_eq!(fs::read(&receipt).unwrap(), historical);
    row["pass"] = true.into();
    fs::write(&receipt, files::encoded(&row).unwrap()).unwrap();
    let actual = crate::regression::live(&config, &fail);
    assert!(replay.finish().is_empty());
    assert!(
        actual.as_ref().err().is_some_and(|e| e
            .to_string()
            .contains("regression score does not match retained evidence")),
        "mutated pass replay terminal code: {:?}",
        actual.ok().map(|(_, code)| code)
    );
}

fn narrative_records(input: &Value, first_note: &str) -> Vec<Value> {
    input["allowed_refs"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(id, refs)| {
            json!({"id":id,"note":if id == "C01" { first_note } else { "Generic annotation." },"sources":[refs[0]]})
        })
        .collect()
}

fn subq_fixture_config() -> Config {
    serde_json::from_value(json!({
        "decision":{"backend":"subq","max_call_microusd":1000},
        "generation":fixture_chat(),
        "limits":{"max_spend_microusd":1000}
    }))
    .unwrap()
}

fn original_decider_fixture_config() -> Config {
    serde_json::from_value(json!({
        "decision":{"backend":"openrouter","model":"perplexity/pplx-decider-v1.3:free","legacy_contract":true},
        "generation":fixture_chat(),
        "limits":{"max_spend_microusd":1000}
    }))
    .unwrap()
}

#[test]
fn classification_evidence_survives_generation_failure() {
    check_classification_evidence_after_failure(Value::Null, "invalid generated JSON schema");
    check_classification_evidence_after_failure(
        json!({"records":[]}),
        "generative record IDs do not match decisions",
    );
}

fn check_classification_evidence_after_failure(reply: Value, expected_error: &str) {
    let lab = Lab::new();
    let out = lab.dir("generation-failure");
    let artifact = out.join("CLASSIFICATION.json");
    let before_generation = Arc::new(std::sync::Mutex::new(None));
    let observed = Arc::clone(&before_generation);
    let artifact_at_dispatch = artifact.clone();
    let mut mock = Mock::with_reply(Some(0.0), Some(0.0), true, move |_| {
        *observed.lock().unwrap() = fs::read(&artifact_at_dispatch).ok();
        reply.clone()
    });
    let cfg = original_decider_fixture_config();
    let error = crate::regression::live(&cfg, &out).unwrap_err();
    assert_eq!(error.to_string(), expected_error);
    assert_eq!(mock.finish().len(), 2);
    assert!(!out.join("REGRESSION.json").exists());
    let at_dispatch = before_generation.lock().unwrap().take();
    assert!(
        at_dispatch.is_some(),
        "classification must already exist when generation receives the request"
    );
    let bytes = fs::read(&artifact).unwrap();
    assert_eq!(at_dispatch.unwrap(), bytes);
    let result: Value = files::parse_json(&bytes).unwrap();
    assert_eq!(result["schema"], "frozen-classification/1");
    assert_eq!(result["mode"], "LIVE_CLASSIFICATION");
    assert_eq!(result["config_sha256"], cfg.hash().unwrap());
    assert_eq!(
        result["packet_sha256"],
        files::hash(include_bytes!("../fixtures/benchmark-input.json"))
    );
    assert_eq!(
        result["gold_sha256"],
        files::hash(include_bytes!("../fixtures/gold-labels.json"))
    );
    assert_eq!(result["predictions"]["cases"]["C01"], "REDUNDANT");
    assert_eq!(result["predictions"]["blockers"]["B1"], "PRESENT");
    assert_eq!(result["metrics"]["matched"], 27);
    assert_eq!(result["metrics"]["unsafe_discard"], 1);
    assert_eq!(result["metrics"]["pass"], false);
    assert_eq!(result["calls"].as_array().unwrap().len(), 1);
    assert_eq!(result["calls"][0]["attempt"]["stage"], "decision");
    assert_eq!(result["calls"][0]["measured"]["http_status"], 200);
    for key in [DEC_KEY, GEN_KEY] {
        privacy::visit_text(&result, &|text| {
            assert!(!text.contains(key));
            Ok(())
        })
        .unwrap();
    }
    let mut replay = Mock::start(None, None, false);
    let error = crate::regression::live(&cfg, &out).unwrap_err();
    assert_eq!(
        error.to_string(),
        "classification already retained; use a fresh reviewed output for another run"
    );
    assert!(replay.finish().is_empty());
    assert_eq!(fs::read(artifact).unwrap(), bytes);
}

#[test]
fn consolidation_proposal_diagnostics_preserve_records() {
    let lab = Lab::new();
    let cfg = original_decider_fixture_config();
    let mut outcomes = Vec::new();
    for (name, proposed, accepted, diagnostic, affected) in [
        (
            "valid",
            json!([{"cases":["C02","C01"],"finding":"Related evidence."}]),
            json!([{"cases":["C01","C02"],"finding":"Related evidence."}]),
            None,
            json!([]),
        ),
        (
            "few",
            json!([{"cases":["C01"],"finding":"Too few."}]),
            json!([]),
            Some("TOO_FEW_MEMBERS"),
            json!(["C01"]),
        ),
        (
            "non-retain",
            json!([{"cases":["C01","C11"],"finding":"Not all eligible."}]),
            json!([]),
            Some("MEMBER_NOT_RETAIN"),
            json!(["C11"]),
        ),
        (
            "duplicate",
            json!([{"cases":["C01","C01"],"finding":"Duplicate."}]),
            json!([]),
            Some("DUPLICATE_CASE_ID"),
            json!(["C01"]),
        ),
        (
            "overlap",
            json!([{"cases":["C03","C02"],"finding":"Rejected overlap."},{"cases":["C02","C01"],"finding":"Related evidence."}]),
            json!([{"cases":["C01","C02"],"finding":"Related evidence."}]),
            Some("OVERLAP_ACCEPTED"),
            json!(["C02"]),
        ),
        (
            "conflict",
            json!([{"cases":["C02","C01"],"finding":"Redundant: rejected finding."}]),
            json!([]),
            Some("FINDING_LABEL_CONFLICT"),
            json!(["C01", "C02"]),
        ),
        (
            "credential",
            json!([{"cases":["C02","C01"],"finding":DEC_KEY}]),
            json!([]),
            Some("FINDING_CREDENTIAL"),
            json!(["C01", "C02"]),
        ),
        (
            "private",
            json!([{"cases":["C02","C01"],"finding":"Contact fixture@example.test."}]),
            json!([]),
            Some("FINDING_PRIVATE"),
            json!(["C01", "C02"]),
        ),
        (
            "schema",
            json!([{"cases":["C02","C01"],"finding":"Rejected content.","decision":"RETAIN"}]),
            json!([]),
            Some("INVALID_GROUP_SCHEMA"),
            json!(["C01", "C02"]),
        ),
        (
            "unknown-id",
            json!([{"cases":["C01",GEN_KEY],"finding":"Invalid ID."}]),
            json!([]),
            Some("MEMBER_NOT_RETAIN"),
            json!([]),
        ),
        (
            "bad-text",
            json!([{"cases":["C01","C02"],"finding":"First\nsecond"}]),
            json!([]),
            Some("FINDING_INVALID_TEXT"),
            json!(["C01", "C02"]),
        ),
    ] {
        let out = lab.dir(name);
        let mut mock = Mock::with_reply(
            Some(0.0),
            Some(0.0),
            false,
            move |input| json!({"records":narrative_records(input, "Generic annotation."),"groups":proposed}),
        );
        let result = crate::regression::live(&cfg, &out);
        assert_eq!(mock.finish().len(), 2);
        match result {
            Ok((receipt, 0)) => {
                let narrative = &receipt["evidence"]["narrative"];
                let expected = diagnostic.map_or_else(
                    || json!([]),
                    |code| json!([{"code":code,"case_ids":affected,"count":1}]),
                );
                let observed = (
                    narrative["groups"].clone(),
                    receipt["consolidation"].clone(),
                );
                let expected = (
                    accepted,
                    json!({"complete":diagnostic.is_none(),"diagnostics":expected}),
                );
                outcomes.push((name, observed == expected, format!("{observed:?}")));
                assert_eq!(narrative["records"].as_array().unwrap().len(), 28);
                assert_eq!(receipt["matched"], 28);
                assert_eq!(receipt["annotation_proxies"]["count"], 28);
                let mut replay = Mock::start(None, None, false);
                assert_eq!(
                    crate::regression::live(&cfg, &out).unwrap(),
                    (receipt.clone(), 0)
                );
                assert!(replay.finish().is_empty());
                for file in ["REGRESSION.json", "CLASSIFICATION.json"] {
                    let value: Value = files::read_json(&out.join(file)).unwrap();
                    privacy::visit_text(&value, &|text| {
                        assert!(!text.contains(DEC_KEY) && !text.contains(GEN_KEY));
                        Ok(())
                    })
                    .unwrap();
                }
            }
            other => outcomes.push((name, false, format!("{other:?}"))),
        }
    }
    assert!(outcomes.iter().all(|(_, pass, _)| *pass), "{outcomes:?}");
}

#[test]
fn consolidation_large_response_fresh_receipt_replays() {
    const REPEATS: usize = 120_000;
    let lab = Lab::new();
    let out = lab.dir("large-consolidation-response");
    let config = original_decider_fixture_config();
    let mut mock = Mock::with_reply(Some(0.0), None, false, |input| {
        let mut groups = vec![json!(0); REPEATS];
        groups.extend([
            json!({"cases":["C02","C01"],"finding":"Related evidence."}),
            json!({"cases":["C02","C01"],"finding":GEN_KEY}),
            json!({"cases":["C01","C02"],"finding":GEN_KEY}),
            json!({"cases":["C02","C03"],"finding":GEN_KEY}),
            json!({"cases":["C03","C02"],"finding":GEN_KEY}),
        ]);
        json!({"records":narrative_records(input, "Generic annotation."),"groups":groups})
    });
    let (fresh, code) = crate::regression::live(&config, &out).unwrap();
    assert_eq!(mock.finish().len(), 2);
    assert_eq!(code, 0);
    let sent_bytes = mock.response_bytes.load(Ordering::Relaxed);
    assert!((1..256 * 1024).contains(&sent_bytes));
    let path = out.join("REGRESSION.json");
    let persisted = fs::read(&path).unwrap();
    let mut mock = Mock::start(None, None, false);
    let replay = crate::regression::live(&config, &out);
    assert!(mock.finish().is_empty());
    println!(
        "loopback response bytes: {sent_bytes}; fresh receipt bytes: {}; replay: {}",
        persisted.len(),
        replay
            .as_ref()
            .map_or_else(|e| e.to_string(), |(_, code)| format!("exit {code}"))
    );
    assert_eq!(replay.unwrap(), (fresh.clone(), 0));
    assert_eq!(fs::read(&path).unwrap(), persisted);
    assert!(persisted.len() as u64 <= files::MAX_JSON);
    assert_eq!(files::encoded(&fresh).unwrap(), persisted);
    assert_eq!(fresh["matched"], 28);
    assert_eq!(
        fresh["evidence"]["narrative"]["records"]
            .as_array()
            .unwrap()
            .len(),
        28
    );
    assert_eq!(
        fresh["evidence"]["narrative"]["groups"],
        json!([{"cases":["C01","C02"],"finding":"Related evidence."}])
    );
    assert_eq!(
        fresh["consolidation"],
        json!({"complete":false,"diagnostics":[
            {"code":"INVALID_GROUP_SCHEMA","case_ids":[],"count":REPEATS},
            {"code":"FINDING_CREDENTIAL","case_ids":["C01","C02"],"count":2},
            {"code":"FINDING_CREDENTIAL","case_ids":["C02","C03"],"count":2}
        ]})
    );
    privacy::visit_text(&fresh, &|text| {
        assert!(!text.contains(DEC_KEY) && !text.contains(GEN_KEY));
        Ok(())
    })
    .unwrap();

    // The digest alone is not the diagnostic-schema validator. Exercise each
    // structural check on retained data before any replay output.
    let rows = fresh["consolidation"]["diagnostics"].as_array().unwrap();
    for (kind, invalid) in [
        (
            "zero count",
            json!([{"code":"INVALID_GROUP_SCHEMA","case_ids":[],"count":0}]),
        ),
        (
            "aggregate count overflow",
            json!([rows[0], {"code":"FINDING_CREDENTIAL","case_ids":["C01","C02"],"count":REPEATS}]),
        ),
        (
            "same key with different counts",
            json!([rows[0], {"code":"INVALID_GROUP_SCHEMA","case_ids":[],"count":1}]),
        ),
        ("out of order", json!([rows[2], rows[1]])),
        (
            "unbound case ID",
            json!([{"code":"TOO_FEW_MEMBERS","case_ids":["C99"],"count":1}]),
        ),
    ] {
        let mut tampered = fresh.clone();
        tampered["consolidation"]["diagnostics"] = invalid;
        let altered = files::encoded(&tampered).unwrap();
        fs::write(&path, &altered).unwrap();
        let mut mock = Mock::start(None, None, false);
        let error = crate::regression::live(&config, &out).unwrap_err();
        assert!(mock.finish().is_empty());
        assert_eq!(
            error.to_string(),
            "invalid retained consolidation diagnostics",
            "{kind}"
        );
        assert_eq!(fs::read(&path).unwrap(), altered);
    }
}

#[test]
fn regression_refuses_oversize_receipt_before_write() {
    let lab = Lab::new();
    let out = lab.dir("oversize-regression-receipt");
    let config = original_decider_fixture_config();
    // An individually readable journal entry can make the combined receipt
    // exceed the reader's limit independently of proposal aggregation.
    drop(
        crate::batch::bind_output(
            &out,
            &json!({
                "kind":"frozen-regression/4","config":config.hash().unwrap(),
                "packet":files::hash(include_bytes!("../fixtures/benchmark-input.json"))
            }),
        )
        .unwrap(),
    );
    let calls = files::ensure_dir(&out, ".calls").unwrap();
    let attempt = files::encoded(&json!({
        "job":"frozen","stage":"generation","model_requested":"fixture","privacy":"fixture",
        "reasoning_control":"x".repeat(files::MAX_JSON as usize - 1024),"ceiling_microusd":0
    }))
    .unwrap();
    assert!(attempt.len() as u64 <= files::MAX_JSON);
    files::create(&calls, "000.start.json", &attempt).unwrap();

    let mut mock = Mock::start(Some(0.0), None, false);
    let result = crate::regression::live(&config, &out);
    assert_eq!(mock.finish().len(), 2);
    let classifier: Value = files::read_json(&out.join("CLASSIFICATION.json")).unwrap();
    assert_eq!(classifier["metrics"]["matched"], 28);
    assert_eq!(classifier["calls"].as_array().unwrap().len(), 1);
    let regression_path = out.join("REGRESSION.json");
    let written_bytes = fs::metadata(&regression_path).ok().map(|m| m.len());
    assert_eq!(
        (
            result.map_or_else(|e| e.to_string(), |(_, code)| format!("exit {code}")),
            written_bytes
        ),
        ("regression receipt exceeds replay byte limit".into(), None)
    );
    assert!(files::missing(&regression_path).unwrap());
}

#[test]
fn batch_reports_incomplete_consolidation_without_dropping_records() {
    let lab = Lab::new();
    let root = lab.dir("batch");
    let mut mock = Mock::with_reply(Some(0.0), None, false, |input| {
        let records = narrative_records(input, "Generic annotation.");
        json!({"groups":[{"cases":[records[0]["id"]], "finding":GEN_KEY}],"records":records})
    });
    let (result, out) = batch_with_line(
        &root,
        "Approved utility evidence.",
        json!({"backend":"openrouter"}),
        fixture_chat(),
    );
    assert_eq!(mock.finish().len(), 2);
    let batch = result.unwrap();
    let report = &batch["workspaces"][0];
    let id = report["id"].as_str().unwrap();
    let manifest: Value = files::read_json(&out.join(id).join("MANIFEST.json")).unwrap();
    let record = &manifest["records"][0];
    assert_eq!(manifest["records"].as_array().unwrap().len(), 1);
    assert_eq!(record["decision"], "RETAIN");
    assert_eq!(record["reported_rationale"], "Generic annotation.");
    assert_eq!(manifest["reported_consolidations"], json!([]));
    let diagnostics = report["issues"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .find_map(|s| s.strip_prefix("consolidation incomplete: "))
        .expect("batch must report incomplete consolidation");
    assert_eq!(
        serde_json::from_str::<Value>(diagnostics).unwrap(),
        json!([{"code":"TOO_FEW_MEMBERS","case_ids":[record["id"]],"count":1}])
    );
    assert_eq!(report["recommendation"], "REVIEW_REQUIRED");
    for value in [batch, manifest] {
        privacy::visit_text(&value, &|text| {
            assert!(!text.contains(GEN_KEY));
            Ok(())
        })
        .unwrap();
    }
}

#[test]
fn original_decider_contract_is_preserved() {
    let lab = Lab::new();
    let out = lab.dir("original-decider");
    let mut mock = Mock::start(None, None, false);
    let (_receipt, _code) =
        crate::regression::live(&original_decider_fixture_config(), &out).unwrap();
    let requests = mock.finish();
    assert_eq!(requests.len(), 2);
    let body = &requests[0].1;
    assert_eq!(body["model"], "perplexity/pplx-decider-v1.3:free");
    assert!(
        body.get("provider").is_none(),
        "legacy Decider contract must omit provider"
    );
    let state: Value = serde_json::from_str(body["state"].as_str().unwrap()).unwrap();
    let mut keys = state
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec!["blocker_candidates", "cases", "task", "utility_criteria"]
    );
    let questions = &body["questions"];
    assert!(questions.get("c01").is_some());
    assert!(questions.get("b1").is_some());
    assert_eq!(questions["c01"]["type"], "choice");
    assert_eq!(
        questions["c01"]["criteria"]["RETAIN"],
        "Unique decisive evidence; keep."
    );
    assert_eq!(questions["b1"]["type"], "noul");
}

#[test]
fn deterministic_combine_passes_read_only_subq_context() {
    let lab = Lab::new();
    let out = lab.dir("mismatch");
    // SubQ's synthetic C01 differs from gold. The generator must receive
    // the actual classifier output, not gold, and need not echo any label.
    let mut mock = Mock::with_reply(Some(0.0), Some(0.0), true, |input| {
        let note = if input["authoritative_labels"]["C01"] == "REDUNDANT" {
            "The workspace README identifies the layer as disposable."
        } else {
            "The classifier context is missing."
        };
        json!({"records":narrative_records(input, note)})
    });
    let (receipt, code) = crate::regression::live(&subq_fixture_config(), &out).unwrap();
    let requests = mock.finish();
    assert_eq!(requests.len(), 2);
    let messages = &requests[1].1["messages"];
    let input: Value = serde_json::from_str(messages[1]["content"].as_str().unwrap()).unwrap();
    assert_eq!(
        input["authoritative_labels"], receipt["evidence"]["predictions"]["cases"],
        "generator must receive exactly the classifier's case labels"
    );
    assert_eq!(input["authoritative_labels"]["C01"], "REDUNDANT");
    assert_eq!(code, 1);
    assert_eq!(receipt["matched"], 27);
    assert_eq!(receipt["mismatches"][0]["observed"], "REDUNDANT");
    let first = &receipt["evidence"]["narrative"]["records"][0];
    assert_eq!(
        first["note"],
        "The workspace README identifies the layer as disposable."
    );
    assert!(first.get("decision").is_none());
}

#[test]
fn deterministic_combine_at_live_boundary() {
    let lab = Lab::new();
    let config = subq_fixture_config();
    let mut observed = Vec::new();
    let cases = [
        ("valid", "passed"),
        ("valid-group", "passed"),
        ("contradictory-note", "generative classification conflict"),
        ("decision", "invalid generated JSON schema"),
        ("dececision", "invalid generated JSON schema"),
        ("positional-record", "invalid generated JSON schema"),
        ("missing", "generative record IDs do not match decisions"),
        ("extra", "generative record IDs do not match decisions"),
        ("duplicate", "generative record IDs do not match decisions"),
        ("foreign-ref", "invalid generative source reference"),
        ("multiline", "invalid bounded single-line text"),
    ];
    for (case, _) in cases {
        let out = lab.dir(case);
        let mut mock = Mock::with_reply(Some(0.0), Some(0.0), false, move |input| {
            let mut records = narrative_records(input, "[rEtAiN]: An UNKNOWN_STATUS entry.");
            let mut groups = Vec::new();
            match case {
                "valid-group" => groups
                    .push(json!({"cases":["C02","C01"],"finding":"RETAIN: Related evidence."})),
                "contradictory-note" => records[0]["note"] = "This is (redundant).".into(),

                "decision" | "dececision" => {
                    let gold: Value =
                        files::parse_json(include_bytes!("../fixtures/gold-labels.json")).unwrap();
                    for row in &mut records {
                        let id = row["id"].as_str().unwrap();
                        row[case] = gold["cases"][id]["decision"].clone();
                    }
                }
                "positional-record" => {
                    records[0] = json!(["C01", "Generic annotation.", ["S1"]]);
                }
                "missing" => {
                    records.pop();
                }
                "extra" => records.push(json!({"id":"C99","note":"Extra.","sources":["S1"]})),
                "duplicate" => records[1]["id"] = "C01".into(),
                "foreign-ref" => records[0]["sources"][0] = "S11".into(),
                "multiline" => records[0]["note"] = "First\u{2028}second".into(),

                _ => {}
            }
            records.reverse();
            if case == "valid" {
                json!({"records":records})
            } else {
                json!({"records":records,"groups":groups})
            }
        });
        let result = crate::regression::live(&config, &out);
        let requests = mock.finish();
        assert_eq!(requests.len(), 2, "{case}: both stages must run");
        assert!(requests[0].0.contains("/decisions"));
        assert!(requests[1].0.contains("/chat/completions"));
        let messages = &requests[1].1["messages"];
        let user_text = messages[1]["content"].as_str().unwrap();
        let input: Value = serde_json::from_str(user_text).unwrap();
        let system_text = messages[0]["content"].as_str().unwrap();
        let labels = input["authoritative_labels"].as_object().unwrap();
        let refs = input["allowed_refs"].as_object().unwrap();
        let wire_has_read_only_context = input.as_object().unwrap().len() == 3
            && labels.keys().eq(refs.keys())
            && input["state"].as_object().unwrap().len() == 2
            && input["state"]["cases"][0]["id"] == "C01"
            && input["state"]["cases"][0]["facts"].is_array()
            && input["state"]["sources"].is_object()
            && system_text.contains("read-only context")
            && system_text.contains("with only id, note, and sources");
        let receipt = out.join("REGRESSION.json");
        let outcome = match result {
            Ok((value, 0)) => {
                assert_eq!(value["matched"], 28);
                assert_eq!(value["evidence"]["predictions"]["cases"]["C01"], "RETAIN");
                let narrative = &value["evidence"]["narrative"];
                assert_eq!(narrative["records"][0]["id"], "C01");
                if case == "valid-group" {
                    assert_eq!(narrative["groups"][0]["cases"], json!(["C01", "C02"]));
                }
                assert_eq!(fs::read(&receipt).unwrap(), files::encoded(&value).unwrap());
                "passed".to_owned()
            }
            Ok((_, code)) => format!("unexpected exit {code}"),
            Err(e) => e.to_string(),
        };
        observed.push((case, wire_has_read_only_context, receipt.exists(), outcome));
    }
    let expected = cases.map(|(case, outcome)| (case, true, outcome == "passed", outcome));
    assert_eq!(
        observed
            .iter()
            .map(|(case, wire, disk, outcome)| (*case, *wire, *disk, outcome.as_str()))
            .collect::<Vec<_>>(),
        expected
    );
}

#[test]
fn deterministic_combine_replay_rejects_mutated_evidence() {
    let lab = Lab::new();
    let out = lab.dir("matched");
    let config = subq_fixture_config();
    let mut matched = Mock::start(Some(0.0), Some(0.0), false);
    let (clean, code) = crate::regression::live(&config, &out).unwrap();
    assert_eq!(code, 0);
    assert_eq!(matched.finish().len(), 2);
    let mut replay = Mock::start(None, None, false);
    assert_eq!(
        crate::regression::live(&config, &out).unwrap(),
        (clean.clone(), 0)
    );
    const RECORD: &str = "/evidence/narrative/records/0";
    let receipt = out.join("REGRESSION.json");
    let mut outcomes = Vec::new();
    for (pointer, replacement) in [
        (format!("{RECORD}/note"), json!("A changed annotation.")),
        (format!("{RECORD}/note"), json!("This is redundant.")),
        ("/evidence/predictions/cases/C01".into(), json!("UNKNOWN")),
        ("/calls/0/measured/output_tokens".into(), json!(17)),
        (RECORD.into(), json!(["C01", "Generic annotation.", ["S1"]])),
    ] {
        let mut changed = clean.clone();
        *changed.pointer_mut(&pointer).unwrap() = replacement;
        let encoded = files::encoded(&changed).unwrap();
        fs::write(&receipt, &encoded).unwrap();
        outcomes.push(crate::regression::live(&config, &out).map_or_else(
            |e| e.to_string(),
            |(_, code)| format!("replayed at exit {code}"),
        ));
        assert_eq!(fs::read(&receipt).unwrap(), encoded);
    }
    assert!(replay.finish().is_empty());
    assert_eq!(
        outcomes,
        [
            "regression score does not match retained evidence",
            "generative classification conflict",
            "regression score does not match retained evidence",
            "regression score does not match retained evidence",
            "invalid retained regression evidence",
        ]
    );
    assert!(clean.pointer(RECORD).unwrap().get("decision").is_none());
    assert!(files::is_hash(clean["draft_sha256"].as_str().unwrap()));

    // Alter only the sidecar classification score, not the final receipt.
    let classifier = out.join("CLASSIFICATION.json");
    let mut changed: Value = files::read_json(&classifier).unwrap();
    changed["metrics"]["matched"] = json!(27);
    let changed = files::encoded(&changed).unwrap();
    fs::write(&classifier, &changed).unwrap();
    fs::write(&receipt, files::encoded(&clean).unwrap()).unwrap();
    let mut replay = Mock::start(None, None, false);
    assert_eq!(
        crate::regression::live(&config, &out)
            .unwrap_err()
            .to_string(),
        "regression score does not match retained evidence"
    );
    assert!(replay.finish().is_empty());
    assert_eq!(fs::read(&classifier).unwrap(), changed);
}

#[test]
fn retained_regression_draft_excludes_configured_values() {
    const CHILD_OUTPUT: &str = "DISTILL_ROUND2_TEST_OUTPUT";
    const MARKER: &str = "DISTILL_TEST_CLI_STDOUT";
    const REFUSAL: &str = "evidence-distill: redaction-pattern violation (credential withheld)\n";
    if let Ok(out) = std::env::var(CHILD_OUTPUT) {
        let port: u16 = std::env::var("DISTILL_ROUND2_TEST_PORT")
            .unwrap()
            .parse()
            .unwrap();
        assert_ne!(port, 0);
        ROUTES.with_borrow_mut(|routes| {
            *routes = Some(Routes {
                base: format!("http://127.0.0.1:{port}"),
            });
        });
        let config = std::env::var("DISTILL_ROUND2_TEST_CONFIG").unwrap();
        println!("{MARKER}");
        io::stdout().flush().unwrap();
        // Run the production CLI dispatcher and its stdout writer in the child.
        let code = match crate::run(&["regression".into(), "--live".into(), config, out]) {
            Ok(code) => code,
            Err(error) => {
                eprintln!("evidence-distill: {error:#}");
                2
            }
        };
        std::process::exit(i32::from(code));
    }

    let lab = Lab::new();
    let control = lab.dir("generic");
    let config = lab.0.join("config.json");
    fs::write(
        &config,
        files::encoded(&json!({"generation":fixture_chat()})).unwrap(),
    )
    .unwrap();
    let run = |out: &Path| {
        let port = ROUTES.with_borrow(|r| {
            r.as_ref()
                .unwrap()
                .base
                .rsplit(':')
                .next()
                .unwrap()
                .to_owned()
        });
        let (_, module) = module_path!().split_once("::").unwrap();
        let test = format!("{module}::retained_regression_draft_excludes_configured_values");
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &test, "--nocapture"])
            .env(CHILD_OUTPUT, out)
            .env("DISTILL_ROUND2_TEST_PORT", port)
            .env("DISTILL_ROUND2_TEST_CONFIG", &config)
            .output()
            .unwrap();
        let stdout = String::from_utf8(child.stdout).unwrap();
        let (_, payload) = stdout
            .split_once(&format!("{MARKER}\n"))
            .expect("child must reach the CLI dispatcher");
        (
            child.status.code(),
            payload.to_owned(),
            String::from_utf8(child.stderr).unwrap(),
        )
    };
    let note_path = "/evidence/narrative/records/0/note";
    let contains_note = |data: &[u8], note: &str| {
        serde_json::from_slice::<Value>(data)
            .ok()
            .is_some_and(|v| v.pointer(note_path).and_then(Value::as_str) == Some(note))
    };

    let mut matched = Mock::start(Some(0.0), Some(0.0), false);
    let (code, stdout, stderr) = run(&control);
    assert_eq!(matched.finish().len(), 2);
    assert_eq!(code, Some(0), "matched control must complete");
    assert!(stderr.is_empty());
    let control_receipt = control.join("REGRESSION.json");
    let clean = fs::read(&control_receipt).unwrap();
    assert_eq!(stdout.as_bytes(), clean);
    assert!(contains_note(&clean, "Generic annotation."));
    let scored: Value = serde_json::from_slice(&clean).unwrap();
    assert_eq!(scored["matched"], 28);
    assert_eq!(scored["evidence"]["narrative"]["records"][0]["id"], "C01");
    let mut replay_mock = Mock::start(None, None, false);
    assert_eq!(run(&control), (Some(0), stdout, String::new()));
    assert!(replay_mock.finish().is_empty());

    let mut fresh = Vec::new();
    let mut replay = Vec::new();
    for (case, key) in [("first", DEC_KEY), ("second", GEN_KEY)] {
        let out = lab.dir(case);
        let mut mock = Mock::with_note(Some(0.0), Some(0.0), false, key);
        let (code, stdout, stderr) = run(&out);
        assert_eq!(
            mock.finish().len(),
            2,
            "echo case must reach the provider response"
        );
        let receipt = out.join("REGRESSION.json");
        let disk = match fs::read(&receipt) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => panic!("cannot inspect regression receipt: {e}"),
        };
        fresh.push((
            code,
            disk.is_some(),
            disk.as_deref().is_some_and(|d| contains_note(d, key)),
            contains_note(stdout.as_bytes(), key),
            stdout.is_empty() && stderr == REFUSAL,
        ));

        // Replay must refuse this retained value before any stdout is written.
        let mut input: Value = serde_json::from_slice(&clean).unwrap();
        *input.pointer_mut(note_path).unwrap() = key.into();
        let input = files::encoded(&input).unwrap();
        fs::write(&control_receipt, &input).unwrap();
        let mut mock = Mock::start(None, None, false);
        let (code, stdout, stderr) = run(&control);
        assert!(mock.finish().is_empty());
        assert_eq!(
            fs::read(&control_receipt).unwrap(),
            input,
            "refusal must not rewrite an existing receipt"
        );
        replay.push((
            code,
            contains_note(stdout.as_bytes(), key),
            stdout.is_empty() && stderr == REFUSAL,
        ));
    }
    assert_eq!(
        (fresh, replay),
        (
            vec![(Some(2), false, false, false, true); 2],
            vec![(Some(2), false, true); 2]
        ),
        "fresh: (exit, receipt exists, decoded occurrence on disk, decoded occurrence on stdout, exact refusal); replay: (exit, decoded occurrence on stdout, exact refusal)"
    );
}
