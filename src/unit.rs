use crate::{config, files, inventory, privacy};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs, io,
    path::{Component, Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub const MANIFEST_SCHEMA: &str = "wed-unit/1";
pub const REPORT_SCHEMA: &str = "wed-unit-report/1";
pub const SPEC_SCHEMA: &str = "wed-unit-spec/1";
pub const SIDECAR_SCHEMA: &str = "wed-sidecar/1";
pub const PRESERVATION_RECEIPT_SCHEMA: &str = "wed-preservation/1";
pub const REDACTED_MEMBER_PATH: &str = "<redacted-member>";
pub const REDACTED_EXTERNAL_LOCATOR: &str = "REDACTED";
pub const DEFAULT_MANIFEST_NAME: &str = "wed-unit.json";
pub const MAX_MEMBERS: usize = 4096;
pub const MAX_EXTERNAL_REFS: usize = 512;
pub const MAX_SIDECAR_BYTES: u64 = 256 * 1024;
pub const MAX_RECEIPT_BYTES: u64 = 256 * 1024;
pub const MAX_COPIES: usize = 8;
pub const MAX_PROBE_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_HASH_BYTES: u64 = 40 * 1024 * 1024 * 1024;
const MAX_LOCATOR_LEN: usize = 1024;
const MAX_COMPONENT_LEN: usize = 255;

fn default_member_role() -> String {
    "artifact".to_owned()
}

fn default_true() -> bool {
    true
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtrasPolicy {
    #[default]
    ForbidCandidates,
    ForbidAll,
    Allow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HashAlg {
    #[default]
    Sha256,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RootBinding {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_serial: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OpaqueOptIn {
    pub acknowledged_by: String,
    pub reason: String,
    pub allow_sidecar_hash_binding: bool,
    pub local_only: bool,
}

impl OpaqueOptIn {
    fn satisfies_sidecar_gate(&self) -> bool {
        !self.reason.trim().is_empty() && self.allow_sidecar_hash_binding && self.local_only
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SidecarContentKind {
    Ocr,
    DocumentParse,
    Transcription,
    MediaMetadata,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarIngestSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_kind: Option<SidecarContentKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarBinding {
    pub path: String,
    #[serde(default)]
    pub hash_alg: HashAlg,
    pub digest: String,
    pub producer: String,
    pub schema: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingest: Option<SidecarIngestSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemberSpec {
    #[serde(default = "default_member_role")]
    pub role: String,
    #[serde(default = "default_true")]
    pub required: bool,
    #[serde(default)]
    pub hash_alg: HashAlg,
    pub digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub opaque: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opaque_opt_in: Option<OpaqueOptIn>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_hardlink_alias_of: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sidecar_of: Option<SidecarBinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalRef {
    pub id: String,
    pub locator: String,
    #[serde(default = "default_member_role")]
    pub role: String,
    #[serde(default = "default_true")]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_alg: Option<HashAlg>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_receipt_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UnitManifest {
    pub schema: String,
    pub id: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_binding: Option<RootBinding>,
    #[serde(default)]
    pub extras_policy: ExtrasPolicy,
    pub members: BTreeMap<String, MemberSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_refs: Vec<ExternalRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarDecl {
    pub path: String,
    #[serde(default)]
    pub hash_alg: HashAlg,
    pub producer: String,
    pub schema: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingest: Option<SidecarIngestSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemberDecl {
    #[serde(default = "default_member_role")]
    pub role: String,
    #[serde(default = "default_true")]
    pub required: bool,
    #[serde(default)]
    pub hash_alg: HashAlg,
    #[serde(default, skip_serializing_if = "is_false")]
    pub opaque: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opaque_opt_in: Option<OpaqueOptIn>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_hardlink_alias_of: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sidecar_of: Option<SidecarDecl>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UnitSpec {
    pub schema: String,
    pub id: String,
    pub kind: String,
    #[serde(default)]
    pub extras_policy: ExtrasPolicy,
    pub members: BTreeMap<String, MemberDecl>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_refs: Vec<ExternalRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CompletenessStatus {
    Complete,
    CompleteMissingOptional,
    IncompleteMissingRequired,
    IncompleteUndeclaredExtras,
    BrokenRef,
    Unverifiable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RequiredMembersStatus {
    AllRequiredVerified,
    RequiredIncomplete,
    NotEvaluated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PreservationStatus {
    NotEvaluated,
    Unpreserved,
    PartiallyPreserved,
    VerifiedExact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RetirementStatus {
    NotEvaluated,
    Hold,
    EvidenceReadyOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Disposition {
    PreservedComplete,
    CompleteUnevaluated,
    CompleteUnpreserved,
    RetainedIncomplete,
    UnverifiableRetain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReasonCode {
    Ok,
    MissingRequiredMember,
    MissingOptionalMember,
    HashMismatch,
    SizeMismatch,
    UnresolvableRef,
    ExternalUnprobed,
    OpaqueTaintBlocked,
    HardlinkAliasCollision,
    PathAliasMismatch,
    UnexpectedAds,
    RootBindingMismatch,
    InventoryEnumerationIncomplete,
    UnlistedReparseSkipped,
    SidecarOversized,
    SidecarDuplicateKeys,
    SidecarUnknownSchema,
    SidecarMalformed,
    SidecarPrivacyBlocked,
    SidecarSourcePathMismatch,
    SidecarSourceStale,
    SidecarExtractorMismatch,
    SidecarContentMissing,
    SidecarContentMismatch,
    SidecarContentUnresolvable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum InventoryIssueCategory {
    Unreadable,
    SkippedReparse,
    EntryReadIssue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExtrasVerificationStatus {
    Established,
    Violated,
    NotEstablishedUnreadable,
    NotEstablishedSkippedReparse,
    NotEvaluated,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct InventoryIssue {
    pub path: String,
    pub issue: String,
    pub category: InventoryIssueCategory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RootBindingStatus {
    BoundMatch,
    Unbound,
    BoundMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ManifestSource {
    DefaultInWorkspace,
    ExplicitPath,
    Absent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MemberStatus {
    Verified,
    MissingRequired,
    MissingOptional,
    Mismatch,
    Broken,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SidecarBindingStatus {
    SourceHashBound,
    SourceMismatch,
    SourceMissing,
    OpaqueTaintBlocked,
    SourceUnresolvable,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarSourceRef {
    pub path: String,
    #[serde(default)]
    pub hash_alg: HashAlg,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarExtractor {
    pub producer: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pipeline: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarContentRef {
    pub kind: SidecarContentKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default)]
    pub hash_alg: HashAlg,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CoverageScope {
    Full,
    Partial,
    MetadataOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CoverageLimitation {
    PartialPages,
    TruncatedOutput,
    UnsupportedLayout,
    UnsupportedLanguage,
    MetadataOnly,
    LowConfidenceRegions,
    OmittedImages,
    OmittedTables,
    OmittedAudioChannels,
    EncryptedOrProtectedRegions,
    UnreadableSegments,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarCoverage {
    pub scope: CoverageScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pages_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pages_processed: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segments_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segments_processed: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms_processed: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub streams_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub streams_inspected: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub low_confidence_regions: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<CoverageLimitation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarMetadata {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video_codec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_codec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_rate_hz: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channels: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

impl SidecarMetadata {
    fn is_empty(&self) -> bool {
        self.languages.is_empty()
            && self.container.is_none()
            && self.video_codec.is_none()
            && self.audio_codec.is_none()
            && self.mime_type.is_none()
            && self.width.is_none()
            && self.height.is_none()
            && self.sample_rate_hz.is_none()
            && self.channels.is_none()
            && self.page_count.is_none()
            && self.duration_ms.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarDocument {
    pub schema: String,
    pub source: SidecarSourceRef,
    pub extractor: SidecarExtractor,
    pub content: SidecarContentRef,
    pub coverage: SidecarCoverage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<SidecarMetadata>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SidecarAuthority {
    AssociationOnlySourceIsTruth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SidecarIngestStatus {
    IngestedFull,
    IngestedPartial,
    IngestedMetadataOnly,
    OpaqueTaintBlocked,
    PrivacyBlocked,
    OversizedDocument,
    DuplicateKeys,
    UnknownSchema,
    MalformedDocument,
    SourceUnavailable,
    SourcePathMismatch,
    StaleSource,
    ExtractorMismatch,
    ContentMissing,
    ContentDigestMismatch,
    ContentUnresolvable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ContentVerificationStatus {
    NoContentFile,
    VerifiedMember,
    Missing,
    DigestMismatch,
    SizeMismatch,
    Unresolvable,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct SidecarContentReport {
    pub kind: SidecarContentKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_alg: Option<HashAlg>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    pub verification_status: ContentVerificationStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct SidecarIngestionReport {
    pub status: SidecarIngestStatus,
    pub authority: SidecarAuthority,
    pub source_of_truth_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_source_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared_source_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared_source_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_schema: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extractor: Option<SidecarExtractor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<SidecarContentReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<SidecarCoverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<SidecarMetadata>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct SidecarReport {
    pub target_path: String,
    pub hash_alg: HashAlg,
    pub expected_digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_digest: Option<String>,
    pub producer: String,
    pub schema: String,
    pub binding_status: SidecarBindingStatus,
    pub association_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingestion: Option<SidecarIngestionReport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct MemberReport {
    pub path: String,
    pub role: String,
    pub required: bool,
    pub status: MemberStatus,
    pub reason: ReasonCode,
    pub hash_alg: HashAlg,
    pub expected_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_identity: Option<[u64; 2]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sidecar: Option<SidecarReport>,
}

#[derive(Debug, Clone, Default)]
pub struct CheckOptions {
    pub probe_external: bool,
    pub receipts: BTreeMap<String, PathBuf>,
    pub as_of: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Availability {
    NotProbed,
    ProbedPresent,
    ProbedMissing,
    ProbedUnreachable,
    ProbedDigestMismatch,
    ProbedSizeMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Assurance {
    Contradicted,
    Expired,
    Insufficient,
    Attested,
    Corroborated,
    IndependentCorroborated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExpiryBasis {
    AsOfArgument,
    SystemClock,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PreservationReceiptCopy {
    pub id: String,
    pub locator: String,
    pub provider: String,
    pub administrative_domain: String,
    pub storage_class: String,
    pub retained_until: String,
    pub read_back_sha256: String,
    pub read_back_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PreservationReceiptRecovery {
    pub method: String,
    pub restored_sha256: String,
    pub restored_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PreservationReceipt {
    pub schema: String,
    #[serde(rename = "ref")]
    pub ref_id: String,
    pub locator: String,
    pub digest: String,
    pub bytes: u64,
    pub observed_at: String,
    pub copies: Vec<PreservationReceiptCopy>,
    pub recovery: PreservationReceiptRecovery,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ExternalRefReport {
    pub id: String,
    pub locator: String,
    pub role: String,
    pub required: bool,
    pub reason: ReasonCode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash_alg: Option<HashAlg>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe_receipt_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_availability: Option<Availability>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assurance: Option<Assurance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_observed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluated_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiry_basis: Option<ExpiryBasis>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copies_total: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copies_active: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copies_active_domains: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copies_corroborated: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copies_corroborated_storage_identities: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_retained_until: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct UnlistedExtra {
    pub path: String,
    pub filter: String,
    pub logical_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct CompletenessSection {
    pub status: CompletenessStatus,
    pub required_members_status: RequiredMembersStatus,
    pub authority: String,
    pub reasons: Vec<ReasonCode>,
    pub members_total: usize,
    pub members_verified: usize,
    pub required_total: usize,
    pub required_verified: usize,
    pub required_failed: usize,
    pub optional_total: usize,
    pub optional_verified: usize,
    pub optional_missing: usize,
    pub optional_failed: usize,
    pub drift_count: usize,
    pub external_refs_total: usize,
    pub external_refs_unprobed: usize,
    pub unlisted_extras_count: usize,
    pub unlisted_candidate_count: usize,
    pub extras_verification: ExtrasVerificationStatus,
    pub unreadable_paths_count: usize,
    pub skipped_reparse_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PreservationSection {
    pub status: PreservationStatus,
    pub authority: String,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RetirementSection {
    pub status: RetirementStatus,
    pub authority: String,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct UnitReport {
    pub schema: String,
    pub workspace_id: String,
    pub workspace_snapshot: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_volume_serial: Option<u32>,
    pub manifest_source: ManifestSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit_kind: Option<String>,
    pub root_binding_status: RootBindingStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extras_policy: Option<ExtrasPolicy>,
    pub completeness: CompletenessSection,
    pub preservation: PreservationSection,
    pub retirement: RetirementSection,
    pub disposition: Disposition,
    pub members: Vec<MemberReport>,
    pub external_refs: Vec<ExternalRefReport>,
    pub unlisted_extras: Vec<UnlistedExtra>,
    pub inventory_issues: Vec<InventoryIssue>,
}

pub fn compute_disposition(
    completeness: CompletenessStatus,
    preservation: PreservationStatus,
) -> Disposition {
    match completeness {
        CompletenessStatus::Unverifiable => Disposition::UnverifiableRetain,
        CompletenessStatus::CompleteMissingOptional
        | CompletenessStatus::IncompleteMissingRequired
        | CompletenessStatus::IncompleteUndeclaredExtras
        | CompletenessStatus::BrokenRef => Disposition::RetainedIncomplete,
        CompletenessStatus::Complete => match preservation {
            PreservationStatus::VerifiedExact => Disposition::PreservedComplete,
            PreservationStatus::NotEvaluated => Disposition::CompleteUnevaluated,
            PreservationStatus::Unpreserved | PreservationStatus::PartiallyPreserved => {
                Disposition::CompleteUnpreserved
            }
        },
    }
}

fn default_preservation() -> PreservationSection {
    PreservationSection {
        status: PreservationStatus::NotEvaluated,
        authority: "EXTERNAL_STORE_EVIDENCE_ONLY".to_owned(),
        note: "unit-check is offline and local; preservation is never evaluated here.".to_owned(),
    }
}

fn default_retirement() -> RetirementSection {
    RetirementSection {
        status: RetirementStatus::NotEvaluated,
        authority: "OWNER_CONTROLLER_GATE_ONLY".to_owned(),
        note: "Completeness verification never implies retirement eligibility or approval."
            .to_owned(),
    }
}

fn is_role_slug(s: &str) -> bool {
    let bytes = s.as_bytes();
    (1..=32).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

fn is_slug(s: &str) -> bool {
    let bytes = s.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

pub fn is_valid_slug(s: &str) -> bool {
    is_slug(s)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> Option<u32> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

pub fn parse_rfc3339_utc(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return None;
    }
    let parse_digits = |slice: &[u8]| -> Option<u32> {
        let mut val = 0u32;
        for &ch in slice {
            if !ch.is_ascii_digit() {
                return None;
            }
            val = val * 10 + u32::from(ch - b'0');
        }
        Some(val)
    };
    let year = i64::from(parse_digits(&b[0..4])?);
    let month = parse_digits(&b[5..7])?;
    let day = parse_digits(&b[8..10])?;
    let hour = i64::from(parse_digits(&b[11..13])?);
    let minute = i64::from(parse_digits(&b[14..16])?);
    let second = i64::from(parse_digits(&b[17..19])?);
    let max_day = days_in_month(year, month)?;
    if day == 0 || day > max_day || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}

fn format_rfc3339_utc(epoch_secs: i64) -> String {
    let days = epoch_secs.div_euclid(86_400);
    let secs_of_day = epoch_secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn current_utc_epoch_secs() -> Result<i64> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("SYSTEM_CLOCK_INVALID: system clock precedes Unix epoch")?;
    i64::try_from(dur.as_secs()).context("SYSTEM_CLOCK_INVALID: system clock overflow")
}

fn is_schema_slug(s: &str) -> bool {
    let bytes = s.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && !s.contains("..")
        && !s.ends_with('/')
        && !s.contains("//")
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'/' | b'.')
        })
}

fn is_version_token(s: &str) -> bool {
    let bytes = s.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && !s.contains("..")
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
}

fn is_identity_token(s: &str) -> bool {
    let bytes = s.as_bytes();
    (1..=96).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && !s.contains("..")
        && !s.contains("//")
        && !s.contains(":/")
        && !s.ends_with('/')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/' | b':'))
}

fn is_media_type_token(s: &str) -> bool {
    let bytes = s.as_bytes();
    if !(3..=64).contains(&bytes.len()) || s.contains("..") {
        return false;
    }
    let Some((left, right)) = s.split_once('/') else {
        return false;
    };
    if left.is_empty() || right.is_empty() || right.contains('/') {
        return false;
    }
    let valid_part = |part: &str| {
        let b = part.as_bytes();
        b[0].is_ascii_lowercase()
            && b.iter().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'.' | b'+')
            })
    };
    valid_part(left) && valid_part(right)
}

fn is_language_tag(s: &str) -> bool {
    let bytes = s.as_bytes();
    (2..=16).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && !s.contains("--")
        && !s.ends_with('-')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

fn is_media_token(s: &str) -> bool {
    let bytes = s.as_bytes();
    (1..=32).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && !s.contains("..")
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        })
}

fn validate_sidecar_ingest_spec(spec: &SidecarIngestSpec) -> Result<()> {
    if let Some(limit) = spec.max_bytes {
        ensure!(
            (1..=MAX_SIDECAR_BYTES).contains(&limit),
            "sidecar_of.ingest.max_bytes must be within 1..={MAX_SIDECAR_BYTES}"
        );
    }
    Ok(())
}

fn validate_coverage(cov: &SidecarCoverage) -> bool {
    if cov.limitations.len() > 32 {
        return false;
    }
    let pairs = [
        (cov.pages_processed, cov.pages_total),
        (cov.segments_processed, cov.segments_total),
        (cov.duration_ms_processed, cov.duration_ms_total),
        (cov.streams_inspected, cov.streams_total),
    ];
    let mut has_partial_count = cov.truncated_bytes.is_some_and(|b| b > 0)
        || cov.low_confidence_regions.is_some_and(|n| n > 0);
    for (processed, total) in pairs {
        match (processed, total) {
            (None, None) => (),
            (Some(p), Some(t)) => {
                if p > t {
                    return false;
                }
                if p < t {
                    has_partial_count = true;
                }
            }
            (Some(_), None) | (None, Some(_)) => return false,
        }
    }

    match cov.scope {
        CoverageScope::Full => cov.limitations.is_empty() && !has_partial_count,
        CoverageScope::Partial => !cov.limitations.is_empty(),
        CoverageScope::MetadataOnly => cov.limitations.contains(&CoverageLimitation::MetadataOnly),
    }
}

fn normalize_coverage(mut cov: SidecarCoverage) -> SidecarCoverage {
    let unique: BTreeSet<CoverageLimitation> = cov.limitations.into_iter().collect();
    cov.limitations = unique.into_iter().collect();
    cov
}

fn validate_metadata(meta: &SidecarMetadata) -> bool {
    meta.languages.len() <= 16
        && meta
            .languages
            .iter()
            .map(String::as_str)
            .all(is_language_tag)
        && meta.container.as_deref().is_none_or(is_media_token)
        && meta.video_codec.as_deref().is_none_or(is_media_token)
        && meta.audio_codec.as_deref().is_none_or(is_media_token)
        && meta.mime_type.as_deref().is_none_or(is_media_type_token)
}

fn validate_sidecar_document(
    doc: &SidecarDocument,
    bound_source_path: &str,
    sidecar_path: &str,
) -> bool {
    let content_path_ok = doc.content.path.as_deref().is_none_or(|cp| {
        safe_unit_relative(cp).is_ok()
            && cp != bound_source_path
            && cp != sidecar_path
            && cp != doc.source.path
    });
    let content_sha_ok = match (&doc.content.path, doc.content.sha256.as_deref()) {
        (Some(_), Some(sha)) => files::is_hash(sha),
        (Some(_), None) => false,
        (None, sha) => sha.is_none_or(files::is_hash),
    };
    safe_unit_relative(&doc.source.path).is_ok()
        && files::is_hash(&doc.source.sha256)
        && is_slug(&doc.extractor.producer)
        && is_version_token(&doc.extractor.version)
        && doc.extractor.model.as_deref().is_none_or(is_identity_token)
        && doc
            .extractor
            .pipeline
            .as_deref()
            .is_none_or(is_identity_token)
        && content_sha_ok
        && doc
            .content
            .media_type
            .as_deref()
            .is_none_or(is_media_type_token)
        && content_path_ok
        && validate_coverage(&doc.coverage)
        && doc.metadata.as_ref().is_none_or(validate_metadata)
}

fn is_reserved_windows_name(segment: &str) -> bool {
    let stem = segment
        .split('.')
        .next()
        .unwrap_or(segment)
        .trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    if let Some(rest) = upper
        .strip_prefix("COM")
        .or_else(|| upper.strip_prefix("LPT"))
    {
        let mut chars = rest.chars();
        if let (Some(ch), None) = (chars.next(), chars.next()) {
            return ch.is_ascii_digit() || matches!(ch, '\u{00B9}' | '\u{00B2}' | '\u{00B3}');
        }
    }
    false
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn CompareStringOrdinal(
        lp_string1: *const u16,
        cch_count1: i32,
        lp_string2: *const u16,
        cch_count2: i32,
        b_ignore_case: i32,
    ) -> i32;
    fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
}

#[cfg(windows)]
fn is_remote_drive(path: &Path) -> bool {
    use std::path::Prefix;
    const DRIVE_REMOTE: u32 = 4;
    let Some(Component::Prefix(prefix)) = path.components().next() else {
        return false;
    };
    let drive = match prefix.kind() {
        Prefix::Disk(d) | Prefix::VerbatimDisk(d) => d,
        _ => return false,
    };
    let root = [u16::from(drive), u16::from(b':'), u16::from(b'\\'), 0];
    // SAFETY: null-terminated UTF-16 drive root path "X:\\".
    unsafe { GetDriveTypeW(root.as_ptr()) == DRIVE_REMOTE }
}

#[cfg(windows)]
fn windows_compare_ordinal_ignore_case(a: &[u16], b: &[u16]) -> Result<std::cmp::Ordering> {
    const CSTR_LESS_THAN: i32 = 1;
    const CSTR_EQUAL: i32 = 2;
    const CSTR_GREATER_THAN: i32 = 3;
    let len_a = i32::try_from(a.len()).context("path UTF-16 length overflow")?;
    let len_b = i32::try_from(b.len()).context("path UTF-16 length overflow")?;
    // SAFETY: `a` and `b` are valid UTF-16 slices of exact lengths `len_a` and `len_b`.
    let cmp = unsafe { CompareStringOrdinal(a.as_ptr(), len_a, b.as_ptr(), len_b, 1) };
    match cmp {
        CSTR_LESS_THAN => Ok(std::cmp::Ordering::Less),
        CSTR_EQUAL => Ok(std::cmp::Ordering::Equal),
        CSTR_GREATER_THAN => Ok(std::cmp::Ordering::Greater),
        _ => Err(io::Error::last_os_error().into()),
    }
}

fn check_member_name_collisions<'a>(paths: impl IntoIterator<Item = &'a str>) -> Result<()> {
    #[cfg(windows)]
    {
        let mut encoded: Vec<Vec<u16>> = paths
            .into_iter()
            .map(|p| p.encode_utf16().collect())
            .collect();
        let mut sort_err: Option<anyhow::Error> = None;
        encoded.sort_by(|a, b| {
            if sort_err.is_some() {
                return std::cmp::Ordering::Equal;
            }
            match windows_compare_ordinal_ignore_case(a, b) {
                Ok(ord) => ord,
                Err(e) => {
                    sort_err = Some(e);
                    std::cmp::Ordering::Equal
                }
            }
        });
        if let Some(err) = sort_err {
            return Err(err);
        }
        for pair in encoded.windows(2) {
            ensure!(
                windows_compare_ordinal_ignore_case(&pair[0], &pair[1])?
                    != std::cmp::Ordering::Equal,
                "CASE_FOLD_COLLISION: duplicate case-folded member path"
            );
        }
    }
    #[cfg(not(windows))]
    {
        let mut upper = BTreeSet::new();
        let mut lower = BTreeSet::new();
        for path in paths {
            ensure!(
                upper.insert(path.to_uppercase()) && lower.insert(path.to_lowercase()),
                "CASE_FOLD_COLLISION: duplicate case-folded member path"
            );
        }
    }
    Ok(())
}

pub fn safe_unit_relative(path: &str) -> Result<()> {
    ensure!(files::safe_relative(path), "invalid relative member path");
    for seg in path.split('/') {
        ensure!(
            seg.len() <= MAX_COMPONENT_LEN,
            "path segment exceeds NTFS limit"
        );
        ensure!(
            !seg.ends_with('.') && !seg.ends_with(' '),
            "trailing dot or space in path segment"
        );
        ensure!(
            !seg.contains(['<', '>', '"', '|', '?', '*']),
            "invalid Windows filename character in path segment"
        );
        ensure!(
            !is_reserved_windows_name(seg),
            "reserved Windows device name in path segment"
        );
    }
    Ok(())
}

fn validate_opaque_opt_in(opt: &OpaqueOptIn) -> Result<()> {
    ensure!(
        is_slug(&opt.acknowledged_by),
        "invalid opaque_opt_in.acknowledged_by slug"
    );
    config::text(&opt.reason, 512).context("invalid opaque_opt_in.reason")?;
    Ok(())
}

fn validate_external_refs(refs: &[ExternalRef]) -> Result<()> {
    ensure!(
        refs.len() <= MAX_EXTERNAL_REFS,
        "external_refs limit exceeded"
    );
    let mut ids = BTreeSet::new();
    for r in refs {
        ensure!(is_slug(&r.id), "invalid external_ref id slug");
        ensure!(ids.insert(r.id.clone()), "duplicate external_ref id");
        ensure!(
            !r.locator.trim().is_empty()
                && r.locator.len() <= MAX_LOCATOR_LEN
                && !r.locator.chars().any(char::is_control),
            "invalid external_ref locator"
        );
        ensure!(is_role_slug(&r.role), "invalid external_ref role slug");
        if r.required {
            let digest = r
                .digest
                .as_deref()
                .context("required external_ref must specify digest")?;
            ensure!(
                files::is_hash(digest),
                "invalid required external_ref digest"
            );
        } else if let Some(digest) = &r.digest {
            ensure!(files::is_hash(digest), "invalid external_ref digest");
        }
        if let Some(pin) = &r.probe_receipt_sha256 {
            ensure!(
                files::is_hash(pin),
                "invalid external_ref probe_receipt_sha256"
            );
        }
    }
    Ok(())
}

impl UnitManifest {
    pub fn load_with_hash(path: &Path) -> Result<(Self, String)> {
        let file = files::file(path)
            .map_err(|_| anyhow::anyhow!("MANIFEST_UNAVAILABLE: cannot open manifest file"))?;
        let bytes = files::read_bounded(file, files::MAX_JSON)
            .map_err(|_| anyhow::anyhow!("MANIFEST_UNAVAILABLE: cannot read manifest file"))?;
        let digest = files::hash(&bytes);
        let manifest: Self = files::parse_json(&bytes)?;
        manifest.validate()?;
        Ok((manifest, digest))
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == MANIFEST_SCHEMA,
            "unsupported unit manifest schema (expected {MANIFEST_SCHEMA})"
        );
        ensure!(is_slug(&self.id), "invalid unit manifest id slug");
        ensure!(is_slug(&self.kind), "invalid unit manifest kind slug");
        if let Some(binding) = &self.root_binding {
            ensure!(
                binding.root_id.is_some() || binding.volume_serial.is_some(),
                "root_binding must specify root_id and/or volume_serial"
            );
            if let Some(root_id) = &binding.root_id {
                ensure!(files::is_hash(root_id), "invalid root_binding.root_id");
            }
        }
        ensure!(
            !self.members.is_empty(),
            "unit manifest members cannot be empty"
        );
        ensure!(
            self.members.len() <= MAX_MEMBERS,
            "unit manifest exceeds maximum member count ({MAX_MEMBERS})"
        );
        for (path, spec) in &self.members {
            safe_unit_relative(path)?;
            ensure!(is_role_slug(&spec.role), "invalid member role slug");
            ensure!(
                files::is_hash(&spec.digest),
                "invalid or missing SHA-256 digest for member"
            );
            if let Some(opt) = &spec.opaque_opt_in {
                validate_opaque_opt_in(opt)?;
            }
            if let Some(peer) = &spec.allow_hardlink_alias_of {
                safe_unit_relative(peer)?;
                ensure!(
                    peer != path,
                    "allow_hardlink_alias_of cannot reference itself"
                );
                ensure!(
                    self.members.contains_key(peer),
                    "allow_hardlink_alias_of must name a declared member"
                );
            }
            if let Some(sidecar) = &spec.sidecar_of {
                safe_unit_relative(&sidecar.path)?;
                ensure!(sidecar.path != *path, "sidecar_of cannot reference itself");
                ensure!(files::is_hash(&sidecar.digest), "invalid sidecar_of.digest");
                ensure!(
                    is_slug(&sidecar.producer),
                    "invalid sidecar_of.producer slug"
                );
                ensure!(
                    is_schema_slug(&sidecar.schema),
                    "invalid sidecar_of.schema slug"
                );
                if let Some(ingest) = &sidecar.ingest {
                    let target = self.members.get(&sidecar.path).context(
                        "sidecar_of.path must name a declared member when ingest is enabled",
                    )?;
                    ensure!(
                        target.sidecar_of.is_none(),
                        "sidecar_of.path cannot target another sidecar when ingest is enabled"
                    );
                    validate_sidecar_ingest_spec(ingest)?;
                }
            }
        }
        check_member_name_collisions(self.members.keys().map(String::as_str))?;
        validate_external_refs(&self.external_refs)?;
        Ok(())
    }
}

impl UnitSpec {
    pub fn load(path: &Path) -> Result<Self> {
        let spec: Self = files::read_json(path)?;
        spec.validate()?;
        Ok(spec)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == SPEC_SCHEMA,
            "unsupported unit spec schema (expected {SPEC_SCHEMA})"
        );
        ensure!(is_slug(&self.id), "invalid unit spec id slug");
        ensure!(is_slug(&self.kind), "invalid unit spec kind slug");
        ensure!(
            !self.members.is_empty(),
            "unit spec members cannot be empty"
        );
        ensure!(
            self.members.len() <= MAX_MEMBERS,
            "unit spec exceeds maximum member count ({MAX_MEMBERS})"
        );
        for (path, decl) in &self.members {
            safe_unit_relative(path)?;
            ensure!(is_role_slug(&decl.role), "invalid member role slug");
            if let Some(opt) = &decl.opaque_opt_in {
                validate_opaque_opt_in(opt)?;
            }
            if let Some(peer) = &decl.allow_hardlink_alias_of {
                safe_unit_relative(peer)?;
                ensure!(
                    peer != path,
                    "allow_hardlink_alias_of cannot reference itself"
                );
                ensure!(
                    self.members.contains_key(peer),
                    "allow_hardlink_alias_of must name a declared member"
                );
            }
            if let Some(sidecar) = &decl.sidecar_of {
                safe_unit_relative(&sidecar.path)?;
                ensure!(sidecar.path != *path, "sidecar_of cannot reference itself");
                ensure!(
                    is_slug(&sidecar.producer),
                    "invalid sidecar_of.producer slug"
                );
                ensure!(
                    is_schema_slug(&sidecar.schema),
                    "invalid sidecar_of.schema slug"
                );
                if let Some(ingest) = &sidecar.ingest {
                    let target = self.members.get(&sidecar.path).context(
                        "sidecar_of.path must name a declared member when ingest is enabled",
                    )?;
                    ensure!(
                        target.sidecar_of.is_none(),
                        "sidecar_of.path cannot target another sidecar when ingest is enabled"
                    );
                    validate_sidecar_ingest_spec(ingest)?;
                }
            }
        }
        check_member_name_collisions(self.members.keys().map(String::as_str))?;
        validate_external_refs(&self.external_refs)?;
        Ok(())
    }
}

fn reject_unc_or_device_root(path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        use std::path::Prefix;
        let raw = path.to_string_lossy();
        if raw.starts_with(r"\\") || raw.starts_with("//") {
            let bytes = raw.as_bytes();
            let is_verbatim_disk = bytes.len() >= 6
                && bytes[0] == b'\\'
                && bytes[1] == b'\\'
                && bytes[2] == b'?'
                && bytes[3] == b'\\'
                && bytes[4].is_ascii_alphabetic()
                && bytes[5] == b':';
            ensure!(
                is_verbatim_disk,
                "UNC_ROOT_UNSUPPORTED: UNC or device workspace roots are not supported"
            );
        }
        if let Some(Component::Prefix(prefix)) = path.components().next() {
            match prefix.kind() {
                Prefix::Disk(_) | Prefix::VerbatimDisk(_) => (),
                _ => bail!("UNC_ROOT_UNSUPPORTED: UNC or device workspace roots are not supported"),
            }
        }
    }
    let _ = path;
    Ok(())
}

fn open_workspace_root(workspace: &Path) -> Result<PathBuf> {
    reject_unc_or_device_root(workspace)?;
    let root = files::directory(workspace)?;
    reject_unc_or_device_root(&root)?;
    Ok(root)
}

fn join_relative(root: &Path, relative: &str) -> PathBuf {
    let mut path = root.to_path_buf();
    for seg in relative.split('/') {
        path.push(seg);
    }
    path
}

#[cfg(windows)]
fn open_dir_handle(dir: &Path) -> Result<fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let f = fs::OpenOptions::new()
        .read(true)
        .share_mode(1 | 2 | 4)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir)?;
    let meta = f.metadata()?;
    ensure!(
        meta.is_dir() && !files::linked(&meta),
        "not a plain directory"
    );
    Ok(f)
}

#[cfg(windows)]
fn root_volume_serial(root: &Path) -> Result<Option<u32>> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let dir = open_dir_handle(root)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: live owned directory handle and correctly typed output struct.
    if unsafe { GetFileInformationByHandle(dir.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(Some(info.dwVolumeSerialNumber))
}

#[cfg(not(windows))]
fn root_volume_serial(root: &Path) -> Result<Option<u32>> {
    let _ = root;
    Ok(None)
}

#[cfg(windows)]
fn final_path_by_handle(file: &fs::File) -> Result<String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW, VOLUME_NAME_DOS,
    };
    let handle = file.as_raw_handle();
    let flags = FILE_NAME_NORMALIZED | VOLUME_NAME_DOS;
    // SAFETY: live owned handle; querying required UTF-16 buffer length with null output buffer.
    let needed = unsafe { GetFinalPathNameByHandleW(handle, std::ptr::null_mut(), 0, flags) };
    if needed == 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut buf = vec![0u16; needed as usize];
    // SAFETY: live owned handle and allocated buffer of length `needed`.
    let written = unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), needed, flags) };
    if written == 0 || written >= needed {
        return Err(io::Error::last_os_error().into());
    }
    String::from_utf16(&buf[..written as usize]).context("final handle path is not valid UTF-16")
}

#[cfg(windows)]
fn normalized_root_string(root: &Path) -> Result<String> {
    let dir = open_dir_handle(root)?;
    final_path_by_handle(&dir)
}

#[cfg(not(windows))]
fn normalized_root_string(root: &Path) -> Result<String> {
    root.to_str()
        .map(str::to_owned)
        .context("root path is not UTF-8")
}

#[cfg(windows)]
fn check_unexpected_ads(path: &Path) -> Result<bool> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::{
        Foundation::{ERROR_HANDLE_EOF, GetLastError, HANDLE, INVALID_HANDLE_VALUE},
        Storage::FileSystem::{
            FindClose, FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard,
            WIN32_FIND_STREAM_DATA,
        },
    };

    struct FindGuard(HANDLE);
    impl Drop for FindGuard {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: valid handle obtained from FindFirstStreamW.
                unsafe {
                    FindClose(self.0);
                }
            }
        }
    }

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: WIN32_FIND_STREAM_DATA is a plain C POD struct.
    let mut data: WIN32_FIND_STREAM_DATA = unsafe { std::mem::zeroed() };
    // SAFETY: null-terminated UTF-16 path and valid output buffer.
    let handle = unsafe {
        FindFirstStreamW(
            wide.as_ptr(),
            FindStreamInfoStandard,
            (&mut data as *mut WIN32_FIND_STREAM_DATA).cast(),
            0,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error().into());
    }
    let guard = FindGuard(handle);
    loop {
        let len = data
            .cStreamName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(data.cStreamName.len());
        let name = String::from_utf16(&data.cStreamName[..len])
            .context("stream name is not valid UTF-16")?;
        if name != "::$DATA" {
            return Ok(true);
        }
        // SAFETY: live find handle and valid output buffer.
        let more =
            unsafe { FindNextStreamW(guard.0, (&mut data as *mut WIN32_FIND_STREAM_DATA).cast()) };
        if more == 0 {
            // SAFETY: Win32 thread-local last error after FindNextStreamW == 0.
            let err = unsafe { GetLastError() };
            if err == ERROR_HANDLE_EOF {
                return Ok(false);
            }
            return Err(io::Error::from_raw_os_error(err as i32).into());
        }
    }
}

#[cfg(not(windows))]
fn check_unexpected_ads(_path: &Path) -> Result<bool> {
    Ok(false)
}

enum OpenOutcome {
    Opened {
        file: fs::File,
        logical_bytes: u64,
        identity: (u64, u64),
    },
    Missing,
    Failed(ReasonCode),
}

fn open_verified_member(root: &Path, root_final: &str, relative: &str) -> OpenOutcome {
    if safe_unit_relative(relative).is_err() {
        return OpenOutcome::Failed(ReasonCode::UnresolvableRef);
    }
    let segments: Vec<&str> = relative.split('/').collect();
    let mut current = root.to_path_buf();
    for seg in &segments[..segments.len() - 1] {
        current.push(seg);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if files::linked(&meta) || !meta.is_dir() {
                    return OpenOutcome::Failed(ReasonCode::UnresolvableRef);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return OpenOutcome::Missing,
            Err(_) => return OpenOutcome::Failed(ReasonCode::UnresolvableRef),
        }
    }
    let full = join_relative(root, relative);
    let meta = match fs::symlink_metadata(&full) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return OpenOutcome::Missing,
        Err(_) => return OpenOutcome::Failed(ReasonCode::UnresolvableRef),
    };
    if files::linked(&meta) || !meta.is_file() {
        return OpenOutcome::Failed(ReasonCode::UnresolvableRef);
    }
    let file = match files::file(&full) {
        Ok(f) => f,
        Err(_) => return OpenOutcome::Failed(ReasonCode::UnresolvableRef),
    };
    #[cfg(windows)]
    {
        let expected = format!(
            "{}\\{}",
            root_final.trim_end_matches('\\'),
            relative.replace('/', "\\")
        );
        match final_path_by_handle(&file) {
            Ok(actual) if actual == expected => (),
            Ok(_) => return OpenOutcome::Failed(ReasonCode::PathAliasMismatch),
            Err(_) => return OpenOutcome::Failed(ReasonCode::UnresolvableRef),
        }
        match check_unexpected_ads(&full) {
            Ok(false) => (),
            Ok(true) => return OpenOutcome::Failed(ReasonCode::UnexpectedAds),
            Err(_) => return OpenOutcome::Failed(ReasonCode::UnresolvableRef),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = root_final;
    }
    let extent = match files::extent(&file) {
        Ok(ext) => ext,
        Err(_) => return OpenOutcome::Failed(ReasonCode::UnresolvableRef),
    };
    let logical_bytes = match file.metadata() {
        Ok(m) => m.len(),
        Err(_) => return OpenOutcome::Failed(ReasonCode::UnresolvableRef),
    };
    OpenOutcome::Opened {
        file,
        logical_bytes,
        identity: extent.identity,
    }
}

fn find_hardlink_collisions(
    identities: &BTreeMap<String, (u64, u64)>,
    aliases: &BTreeMap<String, Option<String>>,
) -> BTreeSet<String> {
    let mut by_id: BTreeMap<(u64, u64), Vec<String>> = BTreeMap::new();
    for (path, &id) in identities {
        by_id.entry(id).or_default().push(path.clone());
    }
    let mut colliding = BTreeSet::new();
    for paths in by_id.values() {
        if paths.len() <= 1 {
            continue;
        }
        let group: BTreeSet<&str> = paths.iter().map(String::as_str).collect();
        let mut uncovered = Vec::new();
        let mut cyclic = BTreeSet::new();
        for p in paths {
            let mut cur = p.as_str();
            let mut visited = BTreeSet::new();
            visited.insert(cur);
            let mut has_valid_alias = false;
            while let Some(Some(peer)) = aliases.get(cur) {
                if !group.contains(peer.as_str()) {
                    break;
                }
                has_valid_alias = true;
                if !visited.insert(peer.as_str()) {
                    for node in visited {
                        cyclic.insert(node.to_owned());
                    }
                    break;
                }
                cur = peer.as_str();
            }
            if !has_valid_alias {
                uncovered.push(p.clone());
            }
        }
        if !cyclic.is_empty() {
            colliding.extend(cyclic);
        }
        if uncovered.len() > 1 {
            colliding.extend(uncovered);
        }
    }
    colliding
}

fn hash_member_bounded(
    file: &mut fs::File,
    logical_bytes: u64,
    hashed_bytes: &mut u64,
) -> Result<String> {
    *hashed_bytes = hashed_bytes
        .checked_add(logical_bytes)
        .context("unit hash byte budget overflow")?;
    ensure!(
        *hashed_bytes <= MAX_HASH_BYTES,
        "unit hash byte limit exceeded"
    );
    files::fingerprint(file)
}

fn is_sidecar_tainted(
    sidecar_path: &str,
    target_path: &str,
    member_opaque: bool,
    target_declared_opaque: bool,
    ingest_enabled: bool,
) -> bool {
    member_opaque
        || target_declared_opaque
        || privacy::check_path(target_path).is_err()
        || (ingest_enabled && privacy::check_path(sidecar_path).is_err())
}

fn is_sidecar_chain_tainted<'a, T>(
    members: &'a BTreeMap<String, T>,
    sidecar_path: &'a str,
    member_opaque: bool,
    target_path: &'a str,
    ingest_enabled: bool,
    inspect_member: impl Fn(&'a T) -> (bool, Option<(&'a str, bool)>),
) -> bool {
    let mut visited = BTreeSet::new();
    visited.insert(sidecar_path);
    let mut cur_sidecar = sidecar_path;
    let mut cur_opaque = member_opaque;
    let mut cur_target = target_path;
    let mut cur_ingest = ingest_enabled;
    loop {
        let target_info = members.get(cur_target).map(&inspect_member);
        let target_opaque = target_info.is_some_and(|(opaque, _)| opaque);
        if is_sidecar_tainted(
            cur_sidecar,
            cur_target,
            cur_opaque,
            target_opaque,
            cur_ingest,
        ) {
            return true;
        }
        let Some((_, Some((next_target, next_ingest)))) = target_info else {
            return false;
        };
        if !visited.insert(cur_target) {
            return true;
        }
        cur_sidecar = cur_target;
        cur_opaque = target_opaque;
        cur_target = next_target;
        cur_ingest = next_ingest;
    }
}

fn has_valid_sidecar_opt_in(
    member_opt: Option<&OpaqueOptIn>,
    target_opt: Option<&OpaqueOptIn>,
) -> bool {
    member_opt.is_some_and(OpaqueOptIn::satisfies_sidecar_gate)
        || target_opt.is_some_and(OpaqueOptIn::satisfies_sidecar_gate)
}

struct IngestContext<'a> {
    root: &'a Path,
    root_final: &'a str,
    manifest_members: &'a BTreeMap<String, MemberSpec>,
    member_reports: &'a BTreeMap<String, MemberReport>,
}

struct SidecarSourceObs {
    binding_status: SidecarBindingStatus,
    observed_sha256: Option<String>,
    observed_bytes: Option<u64>,
    binding_failure: Option<(MemberStatus, ReasonCode)>,
}

struct ContentCheckResult {
    report: SidecarContentReport,
    failure: Option<(SidecarIngestStatus, MemberStatus, ReasonCode)>,
}

fn ingest_report_source_path(path: &str) -> &str {
    if privacy::check_path(path).is_ok() {
        path
    } else {
        REDACTED_MEMBER_PATH
    }
}

fn fail_ingestion(
    status: SidecarIngestStatus,
    source_of_truth_path: &str,
    observed_source_sha256: Option<String>,
) -> SidecarIngestionReport {
    SidecarIngestionReport {
        status,
        authority: SidecarAuthority::AssociationOnlySourceIsTruth,
        source_of_truth_path: ingest_report_source_path(source_of_truth_path).to_owned(),
        observed_source_sha256,
        declared_source_path: None,
        declared_source_sha256: None,
        document_schema: None,
        extractor: None,
        content: None,
        coverage: None,
        metadata: None,
    }
}

fn check_ingestion_report_privacy(rep: &SidecarIngestionReport) -> bool {
    let text_ok = |opt: &Option<String>| {
        opt.as_deref()
            .is_none_or(|s| privacy::check_text(s).is_ok())
    };
    let val_ok = |v: serde_json::Result<serde_json::Value>| {
        v.is_ok_and(|val| privacy::visit_text(&val, &privacy::check_text).is_ok())
    };
    let source_path_ok = privacy::check_path(&rep.source_of_truth_path).is_ok();
    let declared_path_ok = rep
        .declared_source_path
        .as_deref()
        .is_none_or(|p| p == rep.source_of_truth_path && privacy::check_path(p).is_ok());
    let content_path_ok = rep
        .content
        .as_ref()
        .and_then(|c| c.path.as_deref())
        .is_none_or(|p| privacy::check_path(p).is_ok());

    source_path_ok
        && declared_path_ok
        && content_path_ok
        && text_ok(&rep.document_schema)
        && rep
            .extractor
            .as_ref()
            .is_none_or(|e| val_ok(serde_json::to_value(e)))
        && rep
            .content
            .as_ref()
            .is_none_or(|c| val_ok(serde_json::to_value(c)))
        && rep
            .metadata
            .as_ref()
            .is_none_or(|m| val_ok(serde_json::to_value(m)))
}

fn finalize_ingestion_report(
    rep: SidecarIngestionReport,
    failure: Option<(MemberStatus, ReasonCode)>,
    source_of_truth_path: &str,
    observed_source_sha256: Option<String>,
) -> (SidecarIngestionReport, Option<(MemberStatus, ReasonCode)>) {
    if check_ingestion_report_privacy(&rep) {
        (rep, failure)
    } else {
        (
            fail_ingestion(
                SidecarIngestStatus::PrivacyBlocked,
                source_of_truth_path,
                observed_source_sha256,
            ),
            Some((MemberStatus::Broken, ReasonCode::SidecarPrivacyBlocked)),
        )
    }
}

fn verify_sidecar_content(
    ctx: &IngestContext<'_>,
    bound_source_path: &str,
    sidecar_path: &str,
    content: &SidecarContentRef,
) -> ContentCheckResult {
    let Some(content_path) = content.path.as_deref() else {
        return ContentCheckResult {
            report: SidecarContentReport {
                kind: content.kind,
                path: None,
                hash_alg: content.sha256.is_some().then_some(content.hash_alg),
                expected_sha256: content.sha256.clone(),
                observed_sha256: None,
                expected_bytes: content.bytes,
                observed_bytes: None,
                media_type: content.media_type.clone(),
                verification_status: ContentVerificationStatus::NoContentFile,
            },
            failure: None,
        };
    };
    let Some(member) = ctx.member_reports.get(content_path) else {
        return ContentCheckResult {
            report: SidecarContentReport {
                kind: content.kind,
                path: None,
                hash_alg: None,
                expected_sha256: None,
                observed_sha256: None,
                expected_bytes: None,
                observed_bytes: None,
                media_type: None,
                verification_status: ContentVerificationStatus::Unresolvable,
            },
            failure: Some((
                SidecarIngestStatus::MalformedDocument,
                MemberStatus::Broken,
                ReasonCode::SidecarMalformed,
            )),
        };
    };
    if ctx
        .manifest_members
        .get(content_path)
        .is_none_or(|m| m.sidecar_of.is_some())
    {
        return ContentCheckResult {
            report: SidecarContentReport {
                kind: content.kind,
                path: None,
                hash_alg: None,
                expected_sha256: None,
                observed_sha256: None,
                expected_bytes: None,
                observed_bytes: None,
                media_type: None,
                verification_status: ContentVerificationStatus::Unresolvable,
            },
            failure: Some((
                SidecarIngestStatus::MalformedDocument,
                MemberStatus::Broken,
                ReasonCode::SidecarMalformed,
            )),
        };
    }
    let Some(expected_sha256) = content.sha256.as_deref() else {
        return ContentCheckResult {
            report: SidecarContentReport {
                kind: content.kind,
                path: Some(content_path.to_owned()),
                hash_alg: None,
                expected_sha256: None,
                observed_sha256: None,
                expected_bytes: content.bytes,
                observed_bytes: None,
                media_type: content.media_type.clone(),
                verification_status: ContentVerificationStatus::Unresolvable,
            },
            failure: Some((
                SidecarIngestStatus::MalformedDocument,
                MemberStatus::Broken,
                ReasonCode::SidecarMalformed,
            )),
        };
    };

    enum ContentObs {
        Observed {
            sha256: String,
            bytes: u64,
            identity: [u64; 2],
        },
        Missing,
        Unresolvable,
    }

    let obs = match member.status {
        MemberStatus::MissingRequired | MemberStatus::MissingOptional => ContentObs::Missing,
        MemberStatus::Broken => ContentObs::Unresolvable,
        MemberStatus::Verified | MemberStatus::Mismatch => match (
            &member.observed_sha256,
            member.observed_bytes,
            member.file_identity,
        ) {
            (Some(sha), Some(bytes), Some(identity)) => ContentObs::Observed {
                sha256: sha.clone(),
                bytes,
                identity,
            },
            _ => ContentObs::Unresolvable,
        },
    };

    match obs {
        ContentObs::Missing => ContentCheckResult {
            report: SidecarContentReport {
                kind: content.kind,
                path: Some(content_path.to_owned()),
                hash_alg: Some(content.hash_alg),
                expected_sha256: Some(expected_sha256.to_owned()),
                observed_sha256: None,
                expected_bytes: content.bytes,
                observed_bytes: None,
                media_type: content.media_type.clone(),
                verification_status: ContentVerificationStatus::Missing,
            },
            failure: Some((
                SidecarIngestStatus::ContentMissing,
                MemberStatus::Broken,
                ReasonCode::SidecarContentMissing,
            )),
        },
        ContentObs::Unresolvable => ContentCheckResult {
            report: SidecarContentReport {
                kind: content.kind,
                path: Some(content_path.to_owned()),
                hash_alg: Some(content.hash_alg),
                expected_sha256: Some(expected_sha256.to_owned()),
                observed_sha256: None,
                expected_bytes: content.bytes,
                observed_bytes: None,
                media_type: content.media_type.clone(),
                verification_status: ContentVerificationStatus::Unresolvable,
            },
            failure: Some((
                SidecarIngestStatus::ContentUnresolvable,
                MemberStatus::Broken,
                ReasonCode::SidecarContentUnresolvable,
            )),
        },
        ContentObs::Observed {
            sha256,
            bytes,
            identity,
        } => {
            let source_identity = ctx
                .member_reports
                .get(bound_source_path)
                .and_then(|r| r.file_identity);
            let sidecar_identity = ctx
                .member_reports
                .get(sidecar_path)
                .and_then(|r| r.file_identity);
            let aliases_source_or_sidecar = source_identity.is_some_and(|id| id == identity)
                || sidecar_identity.is_some_and(|id| id == identity);
            if source_identity.is_none() || sidecar_identity.is_none() {
                ContentCheckResult {
                    report: SidecarContentReport {
                        kind: content.kind,
                        path: Some(content_path.to_owned()),
                        hash_alg: Some(content.hash_alg),
                        expected_sha256: Some(expected_sha256.to_owned()),
                        observed_sha256: Some(sha256),
                        expected_bytes: content.bytes,
                        observed_bytes: Some(bytes),
                        media_type: content.media_type.clone(),
                        verification_status: ContentVerificationStatus::Unresolvable,
                    },
                    failure: Some((
                        SidecarIngestStatus::ContentUnresolvable,
                        MemberStatus::Broken,
                        ReasonCode::SidecarContentUnresolvable,
                    )),
                }
            } else if aliases_source_or_sidecar {
                ContentCheckResult {
                    report: SidecarContentReport {
                        kind: content.kind,
                        path: Some(content_path.to_owned()),
                        hash_alg: Some(content.hash_alg),
                        expected_sha256: Some(expected_sha256.to_owned()),
                        observed_sha256: Some(sha256),
                        expected_bytes: content.bytes,
                        observed_bytes: Some(bytes),
                        media_type: content.media_type.clone(),
                        verification_status: ContentVerificationStatus::Unresolvable,
                    },
                    failure: Some((
                        SidecarIngestStatus::ContentUnresolvable,
                        MemberStatus::Broken,
                        ReasonCode::HardlinkAliasCollision,
                    )),
                }
            } else if sha256 != expected_sha256 {
                ContentCheckResult {
                    report: SidecarContentReport {
                        kind: content.kind,
                        path: Some(content_path.to_owned()),
                        hash_alg: Some(content.hash_alg),
                        expected_sha256: Some(expected_sha256.to_owned()),
                        observed_sha256: Some(sha256),
                        expected_bytes: content.bytes,
                        observed_bytes: Some(bytes),
                        media_type: content.media_type.clone(),
                        verification_status: ContentVerificationStatus::DigestMismatch,
                    },
                    failure: Some((
                        SidecarIngestStatus::ContentDigestMismatch,
                        MemberStatus::Mismatch,
                        ReasonCode::SidecarContentMismatch,
                    )),
                }
            } else if content.bytes.is_some_and(|expected| expected != bytes) {
                ContentCheckResult {
                    report: SidecarContentReport {
                        kind: content.kind,
                        path: Some(content_path.to_owned()),
                        hash_alg: Some(content.hash_alg),
                        expected_sha256: Some(expected_sha256.to_owned()),
                        observed_sha256: Some(sha256),
                        expected_bytes: content.bytes,
                        observed_bytes: Some(bytes),
                        media_type: content.media_type.clone(),
                        verification_status: ContentVerificationStatus::SizeMismatch,
                    },
                    failure: Some((
                        SidecarIngestStatus::ContentDigestMismatch,
                        MemberStatus::Mismatch,
                        ReasonCode::SidecarContentMismatch,
                    )),
                }
            } else {
                ContentCheckResult {
                    report: SidecarContentReport {
                        kind: content.kind,
                        path: Some(content_path.to_owned()),
                        hash_alg: Some(content.hash_alg),
                        expected_sha256: Some(expected_sha256.to_owned()),
                        observed_sha256: Some(sha256),
                        expected_bytes: content.bytes,
                        observed_bytes: Some(bytes),
                        media_type: content.media_type.clone(),
                        verification_status: ContentVerificationStatus::VerifiedMember,
                    },
                    failure: None,
                }
            }
        }
    }
}

fn ingest_sidecar_document(
    ctx: &IngestContext<'_>,
    sidecar_path: &str,
    sc: &SidecarBinding,
    ingest_spec: &SidecarIngestSpec,
    source_obs: &SidecarSourceObs,
) -> (SidecarIngestionReport, Option<(MemberStatus, ReasonCode)>) {
    let Some(sidecar_member) = ctx.member_reports.get(sidecar_path) else {
        return (
            fail_ingestion(
                SidecarIngestStatus::MalformedDocument,
                &sc.path,
                source_obs.observed_sha256.clone(),
            ),
            Some((MemberStatus::Broken, ReasonCode::SidecarMalformed)),
        );
    };
    let (Some(sidecar_sha), Some(sidecar_bytes)) = (
        sidecar_member.observed_sha256.as_deref(),
        sidecar_member.observed_bytes,
    ) else {
        return (
            fail_ingestion(
                SidecarIngestStatus::MalformedDocument,
                &sc.path,
                source_obs.observed_sha256.clone(),
            ),
            Some((MemberStatus::Broken, sidecar_member.reason)),
        );
    };

    let max_bytes = ingest_spec.max_bytes.unwrap_or(MAX_SIDECAR_BYTES);
    if sidecar_bytes > max_bytes {
        return (
            fail_ingestion(
                SidecarIngestStatus::OversizedDocument,
                &sc.path,
                source_obs.observed_sha256.clone(),
            ),
            Some((MemberStatus::Broken, ReasonCode::SidecarOversized)),
        );
    }

    let bytes = match open_verified_member(ctx.root, ctx.root_final, sidecar_path) {
        OpenOutcome::Opened { file, .. } => match files::read_bounded(file, max_bytes) {
            Ok(b) if files::hash(&b) == sidecar_sha => b,
            Ok(_) => {
                return (
                    fail_ingestion(
                        SidecarIngestStatus::MalformedDocument,
                        &sc.path,
                        source_obs.observed_sha256.clone(),
                    ),
                    Some((MemberStatus::Broken, ReasonCode::SidecarMalformed)),
                );
            }
            Err(e) if e.to_string().contains("input byte limit exceeded") => {
                return (
                    fail_ingestion(
                        SidecarIngestStatus::OversizedDocument,
                        &sc.path,
                        source_obs.observed_sha256.clone(),
                    ),
                    Some((MemberStatus::Broken, ReasonCode::SidecarOversized)),
                );
            }
            Err(_) => {
                return (
                    fail_ingestion(
                        SidecarIngestStatus::MalformedDocument,
                        &sc.path,
                        source_obs.observed_sha256.clone(),
                    ),
                    Some((MemberStatus::Broken, ReasonCode::SidecarMalformed)),
                );
            }
        },
        OpenOutcome::Missing | OpenOutcome::Failed(_) => {
            return (
                fail_ingestion(
                    SidecarIngestStatus::MalformedDocument,
                    &sc.path,
                    source_obs.observed_sha256.clone(),
                ),
                Some((MemberStatus::Broken, ReasonCode::SidecarMalformed)),
            );
        }
    };

    let unique = match serde_json::from_slice::<crate::json::Unique>(&bytes) {
        Ok(u) => u.0,
        Err(e) if e.to_string().contains("duplicate JSON object key") => {
            return (
                fail_ingestion(
                    SidecarIngestStatus::DuplicateKeys,
                    &sc.path,
                    source_obs.observed_sha256.clone(),
                ),
                Some((MemberStatus::Broken, ReasonCode::SidecarDuplicateKeys)),
            );
        }
        Err(_) => {
            return (
                fail_ingestion(
                    SidecarIngestStatus::MalformedDocument,
                    &sc.path,
                    source_obs.observed_sha256.clone(),
                ),
                Some((MemberStatus::Broken, ReasonCode::SidecarMalformed)),
            );
        }
    };
    if !unique.is_object() {
        return (
            fail_ingestion(
                SidecarIngestStatus::MalformedDocument,
                &sc.path,
                source_obs.observed_sha256.clone(),
            ),
            Some((MemberStatus::Broken, ReasonCode::SidecarMalformed)),
        );
    }

    if privacy::visit_text(&unique, &privacy::check_text).is_err() {
        return (
            fail_ingestion(
                SidecarIngestStatus::PrivacyBlocked,
                &sc.path,
                source_obs.observed_sha256.clone(),
            ),
            Some((MemberStatus::Broken, ReasonCode::SidecarPrivacyBlocked)),
        );
    }

    match unique.get("schema").and_then(serde_json::Value::as_str) {
        Some(schema) if schema == SIDECAR_SCHEMA => (),
        Some(other) => {
            let mut rep = fail_ingestion(
                SidecarIngestStatus::UnknownSchema,
                &sc.path,
                source_obs.observed_sha256.clone(),
            );
            if is_schema_slug(other) {
                rep.document_schema = Some(other.to_owned());
            }
            return (
                rep,
                Some((MemberStatus::Broken, ReasonCode::SidecarUnknownSchema)),
            );
        }
        None => {
            return (
                fail_ingestion(
                    SidecarIngestStatus::MalformedDocument,
                    &sc.path,
                    source_obs.observed_sha256.clone(),
                ),
                Some((MemberStatus::Broken, ReasonCode::SidecarMalformed)),
            );
        }
    }

    let doc: SidecarDocument = match serde_json::from_value(unique) {
        Ok(d) => d,
        Err(_) => {
            return (
                fail_ingestion(
                    SidecarIngestStatus::MalformedDocument,
                    &sc.path,
                    source_obs.observed_sha256.clone(),
                ),
                Some((MemberStatus::Broken, ReasonCode::SidecarMalformed)),
            );
        }
    };

    if doc
        .content
        .path
        .as_deref()
        .is_some_and(|p| privacy::check_path(p).is_err())
        || (doc.source.path != sc.path && privacy::check_path(&doc.source.path).is_err())
    {
        return (
            fail_ingestion(
                SidecarIngestStatus::PrivacyBlocked,
                &sc.path,
                source_obs.observed_sha256.clone(),
            ),
            Some((MemberStatus::Broken, ReasonCode::SidecarPrivacyBlocked)),
        );
    }

    if !validate_sidecar_document(&doc, &sc.path, sidecar_path)
        || doc.content.path.as_deref().is_some_and(|cp| {
            !ctx.member_reports.contains_key(cp)
                || ctx
                    .manifest_members
                    .get(cp)
                    .is_none_or(|m| m.sidecar_of.is_some())
        })
    {
        return (
            fail_ingestion(
                SidecarIngestStatus::MalformedDocument,
                &sc.path,
                source_obs.observed_sha256.clone(),
            ),
            Some((MemberStatus::Broken, ReasonCode::SidecarMalformed)),
        );
    }

    let report_source_path = ingest_report_source_path(&sc.path);
    let coverage = normalize_coverage(doc.coverage);
    let metadata = doc.metadata.filter(|m| !m.is_empty());
    let mut rep = SidecarIngestionReport {
        status: SidecarIngestStatus::MalformedDocument,
        authority: SidecarAuthority::AssociationOnlySourceIsTruth,
        source_of_truth_path: report_source_path.to_owned(),
        observed_source_sha256: source_obs.observed_sha256.clone(),
        declared_source_path: None,
        declared_source_sha256: Some(doc.source.sha256.clone()),
        document_schema: Some(doc.schema.clone()),
        extractor: Some(doc.extractor.clone()),
        content: None,
        coverage: Some(coverage.clone()),
        metadata,
    };

    if doc.source.path != sc.path {
        rep.status = SidecarIngestStatus::SourcePathMismatch;
        return finalize_ingestion_report(
            rep,
            Some((MemberStatus::Broken, ReasonCode::SidecarSourcePathMismatch)),
            report_source_path,
            source_obs.observed_sha256.clone(),
        );
    }
    rep.declared_source_path = Some(report_source_path.to_owned());

    let source_member_broken = ctx
        .member_reports
        .get(&sc.path)
        .is_some_and(|r| r.status == MemberStatus::Broken);
    let Some(obs_source_sha) = source_obs.observed_sha256.as_deref() else {
        rep.status = SidecarIngestStatus::SourceUnavailable;
        let fail = source_obs
            .binding_failure
            .unwrap_or((MemberStatus::Broken, ReasonCode::UnresolvableRef));
        return finalize_ingestion_report(rep, Some(fail), &sc.path, None);
    };
    if source_member_broken {
        rep.status = SidecarIngestStatus::SourceUnavailable;
        let reason = ctx
            .member_reports
            .get(&sc.path)
            .map_or(ReasonCode::UnresolvableRef, |r| r.reason);
        return finalize_ingestion_report(
            rep,
            Some((MemberStatus::Broken, reason)),
            &sc.path,
            source_obs.observed_sha256.clone(),
        );
    }

    let source_bytes_mismatch = doc
        .source
        .bytes
        .is_some_and(|expected| source_obs.observed_bytes != Some(expected));
    if doc.source.sha256 != obs_source_sha
        || source_bytes_mismatch
        || source_obs.binding_status == SidecarBindingStatus::SourceMismatch
    {
        rep.status = SidecarIngestStatus::StaleSource;
        return finalize_ingestion_report(
            rep,
            Some((MemberStatus::Mismatch, ReasonCode::SidecarSourceStale)),
            &sc.path,
            source_obs.observed_sha256.clone(),
        );
    }

    let expected_kind_mismatch = ingest_spec
        .expected_kind
        .is_some_and(|expected| expected != doc.content.kind);
    if doc.extractor.producer != sc.producer || doc.schema != sc.schema || expected_kind_mismatch {
        rep.status = SidecarIngestStatus::ExtractorMismatch;
        return finalize_ingestion_report(
            rep,
            Some((MemberStatus::Mismatch, ReasonCode::SidecarExtractorMismatch)),
            &sc.path,
            source_obs.observed_sha256.clone(),
        );
    }

    let content_check = verify_sidecar_content(ctx, &sc.path, sidecar_path, &doc.content);
    rep.content = Some(content_check.report);
    if let Some((ingest_status, member_status, reason)) = content_check.failure {
        rep.status = ingest_status;
        return finalize_ingestion_report(
            rep,
            Some((member_status, reason)),
            &sc.path,
            source_obs.observed_sha256.clone(),
        );
    }

    rep.status = match coverage.scope {
        CoverageScope::Full => SidecarIngestStatus::IngestedFull,
        CoverageScope::Partial => SidecarIngestStatus::IngestedPartial,
        CoverageScope::MetadataOnly => SidecarIngestStatus::IngestedMetadataOnly,
    };
    finalize_ingestion_report(rep, None, &sc.path, source_obs.observed_sha256.clone())
}

fn classify_inventory_issues(issues: &BTreeMap<String, &'static str>) -> Vec<InventoryIssue> {
    issues
        .iter()
        .map(|(path, &issue)| {
            let category = match issue {
                "LINK_OR_REPARSE_SKIPPED" => InventoryIssueCategory::SkippedReparse,
                "HASH_FAILED_OR_CHANGED" | "ALLOCATION_OR_OPEN_FAILED" => {
                    InventoryIssueCategory::EntryReadIssue
                }
                _ => InventoryIssueCategory::Unreadable,
            };
            InventoryIssue {
                path: path.clone(),
                issue: issue.to_owned(),
                category,
            }
        })
        .collect()
}

fn evaluate_extras_verification(
    policy: ExtrasPolicy,
    unlisted_extras_count: usize,
    unlisted_candidate_count: usize,
    unreadable_paths_count: usize,
    skipped_reparse_count: usize,
) -> ExtrasVerificationStatus {
    match policy {
        ExtrasPolicy::Allow => ExtrasVerificationStatus::Established,
        ExtrasPolicy::ForbidCandidates => {
            if unlisted_candidate_count > 0 {
                ExtrasVerificationStatus::Violated
            } else if unreadable_paths_count > 0 {
                ExtrasVerificationStatus::NotEstablishedUnreadable
            } else {
                ExtrasVerificationStatus::Established
            }
        }
        ExtrasPolicy::ForbidAll => {
            if unlisted_extras_count > 0 {
                ExtrasVerificationStatus::Violated
            } else if unreadable_paths_count > 0 {
                ExtrasVerificationStatus::NotEstablishedUnreadable
            } else if skipped_reparse_count > 0 {
                ExtrasVerificationStatus::NotEstablishedSkippedReparse
            } else {
                ExtrasVerificationStatus::Established
            }
        }
    }
}

fn has_uri_scheme(s: &str) -> bool {
    let Some((scheme, _)) = s.split_once(':') else {
        return false;
    };
    let bytes = scheme.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn is_unc_or_device_locator(s: &str) -> bool {
    #[cfg(windows)]
    {
        reject_unc_or_device_root(Path::new(s)).is_err()
    }
    #[cfg(not(windows))]
    {
        s.starts_with(r"\\") || s.starts_with("//")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocatorKind {
    NonLocal,
    LocalAbsolute,
    LocalRelative,
    LocalAmbiguous,
}

fn classify_locator(loc: &str) -> LocatorKind {
    if has_uri_scheme(loc) || is_unc_or_device_locator(loc) {
        return LocatorKind::NonLocal;
    }
    #[cfg(windows)]
    {
        let stripped = loc.strip_prefix(r"\\?\").unwrap_or(loc);
        let bytes = stripped.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            if bytes.len() >= 3 && matches!(bytes[2], b'/' | b'\\') {
                LocatorKind::LocalAbsolute
            } else {
                LocatorKind::LocalAmbiguous
            }
        } else if loc.starts_with('/') || loc.starts_with('\\') {
            LocatorKind::LocalAmbiguous
        } else {
            LocatorKind::LocalRelative
        }
    }
    #[cfg(not(windows))]
    {
        if loc.starts_with('/') {
            LocatorKind::LocalAbsolute
        } else {
            LocatorKind::LocalRelative
        }
    }
}

fn is_valid_copy_locator(loc: &str) -> bool {
    if loc.trim().is_empty() || loc.len() > MAX_LOCATOR_LEN || loc.chars().any(char::is_control) {
        return false;
    }
    match classify_locator(loc) {
        LocatorKind::NonLocal => true,
        LocatorKind::LocalRelative | LocatorKind::LocalAmbiguous => false,
        LocatorKind::LocalAbsolute => {
            #[cfg(windows)]
            {
                let stripped = loc.strip_prefix(r"\\?\").unwrap_or(loc);
                let tail = &stripped[3..];
                if tail.is_empty() || tail.ends_with('/') || tail.ends_with('\\') {
                    return false;
                }
                let mut has_segment = false;
                for seg in tail.split(['/', '\\']) {
                    if seg.is_empty() || seg == "." || seg == ".." || seg.contains(':') {
                        return false;
                    }
                    has_segment = true;
                }
                has_segment
            }
            #[cfg(not(windows))]
            {
                let tail = loc.trim_start_matches('/');
                if tail.is_empty() || tail.ends_with('/') {
                    return false;
                }
                let mut has_segment = false;
                for seg in tail.split('/') {
                    if seg.is_empty() || seg == "." || seg == ".." {
                        return false;
                    }
                    has_segment = true;
                }
                has_segment
            }
        }
    }
}

fn normalize_locator_for_collision(loc: &str) -> String {
    if has_uri_scheme(loc) {
        return loc.to_owned();
    }
    let stripped = loc.strip_prefix(r"\\?\").unwrap_or(loc);
    let unified = stripped.replace('\\', "/");
    let mut out = String::with_capacity(unified.len());
    let mut prev_slash = false;
    let is_unc = unified.starts_with("//");
    for (i, ch) in unified.chars().enumerate() {
        if ch == '/' {
            if (i < 2 && is_unc) || !prev_slash {
                out.push('/');
                prev_slash = true;
            }
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    while out.len() > 1 && out.ends_with('/') {
        if out.len() == 3 && out.as_bytes()[1] == b':' {
            break;
        }
        out.pop();
    }
    out
}

enum WalkOutcome {
    NotLocal,
    Missing,
    Unreachable,
    Ready(PathBuf),
}

#[cfg(windows)]
fn walk_windows_local_file(base_root: Option<&Path>, raw_path: &str) -> WalkOutcome {
    let kind = classify_locator(raw_path);
    match kind {
        LocatorKind::NonLocal => return WalkOutcome::NotLocal,
        LocatorKind::LocalAmbiguous => return WalkOutcome::Unreachable,
        LocatorKind::LocalRelative if base_root.is_none() => return WalkOutcome::Unreachable,
        LocatorKind::LocalAbsolute | LocatorKind::LocalRelative => (),
    }

    let (mut cur, mut depth, tail) = if kind == LocatorKind::LocalRelative {
        let Some(root) = base_root else {
            return WalkOutcome::Unreachable;
        };
        let Some(root_str) = root.to_str() else {
            return WalkOutcome::Unreachable;
        };
        if is_unc_or_device_locator(root_str) {
            return WalkOutcome::NotLocal;
        }
        let stripped = root_str.strip_prefix(r"\\?\").unwrap_or(root_str);
        let bytes = stripped.as_bytes();
        if bytes.len() < 3
            || !bytes[0].is_ascii_alphabetic()
            || bytes[1] != b':'
            || !matches!(bytes[2], b'\\' | b'/')
        {
            return WalkOutcome::Unreachable;
        }
        let drive = (bytes[0] as char).to_ascii_uppercase();
        let mut base = PathBuf::from(format!(r"\\?\{drive}:\"));
        if is_remote_drive(&base) {
            return WalkOutcome::NotLocal;
        }
        match fs::symlink_metadata(&base) {
            Ok(m) if m.is_dir() && !files::linked(&m) => (),
            _ => return WalkOutcome::Unreachable,
        }
        let mut d = 0usize;
        for seg in stripped[3..].split(['\\', '/']) {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." || seg.contains(':') {
                return WalkOutcome::Unreachable;
            }
            base.push(seg);
            d += 1;
            match fs::symlink_metadata(&base) {
                Ok(m) if m.is_dir() && !files::linked(&m) => (),
                Err(e) if e.kind() == io::ErrorKind::NotFound => return WalkOutcome::Missing,
                _ => return WalkOutcome::Unreachable,
            }
        }
        (base, d, raw_path)
    } else {
        let stripped = raw_path.strip_prefix(r"\\?\").unwrap_or(raw_path);
        let bytes = stripped.as_bytes();
        if bytes.len() < 3
            || !bytes[0].is_ascii_alphabetic()
            || bytes[1] != b':'
            || !matches!(bytes[2], b'\\' | b'/')
        {
            return WalkOutcome::Unreachable;
        }
        let drive = (bytes[0] as char).to_ascii_uppercase();
        let base = PathBuf::from(format!(r"\\?\{drive}:\"));
        if is_remote_drive(&base) {
            return WalkOutcome::NotLocal;
        }
        match fs::symlink_metadata(&base) {
            Ok(m) if m.is_dir() && !files::linked(&m) => (),
            _ => return WalkOutcome::Unreachable,
        }
        (base, 0usize, &stripped[3..])
    };

    if tail.is_empty() || tail.ends_with('/') || tail.ends_with('\\') {
        return WalkOutcome::Unreachable;
    }
    let segs: Vec<&str> = tail.split(['\\', '/']).collect();
    for (idx, &seg) in segs.iter().enumerate() {
        let is_last = idx + 1 == segs.len();
        if seg.is_empty() || seg == "." {
            if is_last {
                return WalkOutcome::Unreachable;
            }
            continue;
        }
        if seg == ".." {
            if is_last || depth == 0 {
                return WalkOutcome::Unreachable;
            }
            cur.pop();
            depth -= 1;
            continue;
        }
        if seg.contains(':') {
            return WalkOutcome::Unreachable;
        }
        cur.push(seg);
        depth += 1;
        if !is_last {
            match fs::symlink_metadata(&cur) {
                Ok(m) if m.is_dir() && !files::linked(&m) => (),
                Ok(_) => return WalkOutcome::Unreachable,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return WalkOutcome::Missing,
                Err(_) => return WalkOutcome::Unreachable,
            }
        }
    }
    if depth == 0 {
        return WalkOutcome::Unreachable;
    }
    match fs::symlink_metadata(&cur) {
        Ok(m) if m.is_file() && !files::linked(&m) => WalkOutcome::Ready(cur),
        Ok(_) => WalkOutcome::Unreachable,
        Err(e) if e.kind() == io::ErrorKind::NotFound => WalkOutcome::Missing,
        Err(_) => WalkOutcome::Unreachable,
    }
}

#[cfg(not(windows))]
fn walk_unix_local_file(base_root: Option<&Path>, raw_path: &str) -> WalkOutcome {
    let kind = classify_locator(raw_path);
    match kind {
        LocatorKind::NonLocal => return WalkOutcome::NotLocal,
        LocatorKind::LocalAmbiguous => return WalkOutcome::Unreachable,
        LocatorKind::LocalRelative if base_root.is_none() => return WalkOutcome::Unreachable,
        LocatorKind::LocalAbsolute | LocatorKind::LocalRelative => (),
    }

    let (mut cur, mut depth, tail) = if kind == LocatorKind::LocalRelative {
        let Some(root) = base_root else {
            return WalkOutcome::Unreachable;
        };
        let mut base = PathBuf::from("/");
        let mut d = 0usize;
        for comp in root.components() {
            match comp {
                Component::RootDir => (),
                Component::Normal(seg) => {
                    base.push(seg);
                    d += 1;
                    match fs::symlink_metadata(&base) {
                        Ok(m) if m.is_dir() && !files::linked(&m) => (),
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            return WalkOutcome::Missing;
                        }
                        _ => return WalkOutcome::Unreachable,
                    }
                }
                _ => return WalkOutcome::Unreachable,
            }
        }
        (base, d, raw_path)
    } else {
        (PathBuf::from("/"), 0usize, raw_path.trim_start_matches('/'))
    };

    if tail.is_empty() || tail.ends_with('/') {
        return WalkOutcome::Unreachable;
    }
    let segs: Vec<&str> = tail.split('/').collect();
    for (idx, &seg) in segs.iter().enumerate() {
        let is_last = idx + 1 == segs.len();
        if seg.is_empty() || seg == "." {
            if is_last {
                return WalkOutcome::Unreachable;
            }
            continue;
        }
        if seg == ".." {
            if is_last || depth == 0 {
                return WalkOutcome::Unreachable;
            }
            cur.pop();
            depth -= 1;
            continue;
        }
        cur.push(seg);
        depth += 1;
        if !is_last {
            match fs::symlink_metadata(&cur) {
                Ok(m) if m.is_dir() && !files::linked(&m) => (),
                Ok(_) => return WalkOutcome::Unreachable,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return WalkOutcome::Missing,
                Err(_) => return WalkOutcome::Unreachable,
            }
        }
    }
    if depth == 0 {
        return WalkOutcome::Unreachable;
    }
    match fs::symlink_metadata(&cur) {
        Ok(m) if m.is_file() && !files::linked(&m) => WalkOutcome::Ready(cur),
        Ok(_) => WalkOutcome::Unreachable,
        Err(e) if e.kind() == io::ErrorKind::NotFound => WalkOutcome::Missing,
        Err(_) => WalkOutcome::Unreachable,
    }
}

fn walk_local_file(base_root: Option<&Path>, raw_path: &str) -> WalkOutcome {
    #[cfg(windows)]
    {
        walk_windows_local_file(base_root, raw_path)
    }
    #[cfg(not(windows))]
    {
        walk_unix_local_file(base_root, raw_path)
    }
}

#[cfg(windows)]
fn verify_windows_handle_path(file: &fs::File, expected_verbatim: &Path) -> Result<String> {
    let actual = final_path_by_handle(file)?;
    ensure!(
        actual.starts_with(r"\\?\") && !actual.starts_with(r"\\?\UNC\"),
        "handle resolved to non-local path"
    );
    let expected_str = expected_verbatim
        .to_str()
        .context("expected path is not UTF-8")?;
    let actual_u16: Vec<u16> = actual.encode_utf16().collect();
    let expected_u16: Vec<u16> = expected_str.encode_utf16().collect();
    ensure!(
        windows_compare_ordinal_ignore_case(&actual_u16, &expected_u16)?
            == std::cmp::Ordering::Equal,
        "handle path alias mismatch"
    );
    Ok(actual)
}

fn is_same_or_inside_root(final_path: &Path, root: &Path, root_final: &str) -> bool {
    #[cfg(windows)]
    {
        let _ = root;
        files::same_or_inside(final_path, Path::new(root_final))
    }
    #[cfg(not(windows))]
    {
        let _ = root_final;
        files::same_or_inside(final_path, root)
    }
}

enum RawProbeOutcome {
    NotLocal,
    Missing,
    Unreachable,
    Read {
        digest: String,
        logical_bytes: u64,
        identity: (u64, u64),
        final_path: PathBuf,
    },
}

fn is_absolute_or_rooted_locator(loc: &str) -> bool {
    if loc.starts_with('/') || loc.starts_with('\\') {
        return true;
    }
    let bytes = loc.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    let p = Path::new(loc);
    p.is_absolute()
        || matches!(
            p.components().next(),
            Some(Component::Prefix(_) | Component::RootDir)
        )
}

/// Deliberate a08 compatibility exception (privacy over byte-identity):
/// On the no-flag path, `ExternalRefReport` preserves the exact a08 key set and emits safe
/// relative locators verbatim, while absolute/rooted locators (Windows drive, verbatim, UNC,
/// root-relative, Unix `/`) and `privacy::check_path`-rejected locators are always replaced
/// with `REDACTED` so user/host paths cannot leak into reports.
fn report_external_locator(locator: &str) -> String {
    if !is_absolute_or_rooted_locator(locator) && privacy::check_path(locator).is_ok() {
        locator.to_owned()
    } else {
        REDACTED_EXTERNAL_LOCATOR.to_owned()
    }
}

#[cfg(windows)]
fn lexical_local_path(base_root: Option<&Path>, raw_path: &str) -> Option<PathBuf> {
    let kind = classify_locator(raw_path);
    let (mut cur, mut depth, tail) = match kind {
        LocatorKind::NonLocal | LocatorKind::LocalAmbiguous => return None,
        LocatorKind::LocalRelative => {
            let root = base_root?;
            let root_str = root.to_str()?;
            if is_unc_or_device_locator(root_str) {
                return None;
            }
            let stripped = root_str.strip_prefix(r"\\?\").unwrap_or(root_str);
            let bytes = stripped.as_bytes();
            if bytes.len() < 3
                || !bytes[0].is_ascii_alphabetic()
                || bytes[1] != b':'
                || !matches!(bytes[2], b'\\' | b'/')
            {
                return None;
            }
            let drive = (bytes[0] as char).to_ascii_uppercase();
            let mut base = PathBuf::from(format!(r"\\?\{drive}:\"));
            let mut d = 0usize;
            for seg in stripped[3..].split(['\\', '/']) {
                if seg.is_empty() || seg == "." {
                    continue;
                }
                if seg == ".." {
                    if d == 0 {
                        return None;
                    }
                    base.pop();
                    d -= 1;
                } else {
                    base.push(seg);
                    d += 1;
                }
            }
            (base, d, raw_path)
        }
        LocatorKind::LocalAbsolute => {
            let stripped = raw_path.strip_prefix(r"\\?\").unwrap_or(raw_path);
            let bytes = stripped.as_bytes();
            if bytes.len() < 3
                || !bytes[0].is_ascii_alphabetic()
                || bytes[1] != b':'
                || !matches!(bytes[2], b'\\' | b'/')
            {
                return None;
            }
            let drive = (bytes[0] as char).to_ascii_uppercase();
            (
                PathBuf::from(format!(r"\\?\{drive}:\")),
                0usize,
                &stripped[3..],
            )
        }
    };
    for seg in tail.split(['\\', '/']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if depth == 0 {
                return None;
            }
            cur.pop();
            depth -= 1;
        } else {
            cur.push(seg);
            depth += 1;
        }
    }
    (depth > 0).then_some(cur)
}

#[cfg(not(windows))]
fn lexical_local_path(base_root: Option<&Path>, raw_path: &str) -> Option<PathBuf> {
    let kind = classify_locator(raw_path);
    let (mut cur, mut depth, tail) = match kind {
        LocatorKind::NonLocal | LocatorKind::LocalAmbiguous => return None,
        LocatorKind::LocalRelative => {
            let root = base_root?;
            let mut base = PathBuf::from("/");
            let mut d = 0usize;
            for comp in root.components() {
                match comp {
                    Component::RootDir => (),
                    Component::Normal(seg) => {
                        base.push(seg);
                        d += 1;
                    }
                    _ => return None,
                }
            }
            (base, d, raw_path)
        }
        LocatorKind::LocalAbsolute => {
            (PathBuf::from("/"), 0usize, raw_path.trim_start_matches('/'))
        }
    };
    for seg in tail.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if depth == 0 {
                return None;
            }
            cur.pop();
            depth -= 1;
        } else {
            cur.push(seg);
            depth += 1;
        }
    }
    (depth > 0).then_some(cur)
}

fn workspace_relative_from_candidate(
    candidate: &Path,
    root: &Path,
    root_final: &str,
) -> Option<String> {
    if !is_same_or_inside_root(candidate, root, root_final) {
        return None;
    }
    #[cfg(windows)]
    let base = Path::new(root_final);
    #[cfg(not(windows))]
    let base = root;
    let mut cand_comps = candidate.components();
    for r_comp in base.components() {
        let c_comp = cand_comps.next()?;
        #[cfg(windows)]
        {
            if c_comp.as_os_str().to_string_lossy().to_lowercase()
                != r_comp.as_os_str().to_string_lossy().to_lowercase()
            {
                return None;
            }
        }
        #[cfg(not(windows))]
        {
            if c_comp != r_comp {
                return None;
            }
        }
    }
    let parts: Vec<String> = cand_comps
        .filter_map(|c| match c {
            Component::Normal(seg) => Some(seg.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn ws_lexical_base<'a>(root: &'a Path, root_final: &'a str) -> &'a Path {
    #[cfg(windows)]
    {
        let _ = root;
        Path::new(root_final)
    }
    #[cfg(not(windows))]
    {
        let _ = root_final;
        root
    }
}

/// Purely lexical workspace-relative path extraction (zero filesystem calls).
/// Used on the no-probe path and for receipt path redaction so mounted storage is never touched
/// without `--probe-external`.
fn workspace_relative_if_inside_lexical(
    raw_path: &str,
    cwd: Option<&Path>,
    root: &Path,
    root_final: &str,
) -> Option<String> {
    let candidate = lexical_local_path(cwd, raw_path)?;
    workspace_relative_from_candidate(&candidate, root, root_final)
}

struct RedactedPathIndex {
    suppress_all: bool,
    #[cfg(windows)]
    sorted_u16: Vec<Vec<u16>>,
    #[cfg(not(windows))]
    paths: HashSet<String>,
}

impl RedactedPathIndex {
    fn build(raw_paths: impl IntoIterator<Item = String>, suppress_all: bool) -> Self {
        if suppress_all {
            return Self {
                suppress_all: true,
                #[cfg(windows)]
                sorted_u16: Vec::new(),
                #[cfg(not(windows))]
                paths: HashSet::new(),
            };
        }
        let mut unique: HashSet<String> = HashSet::new();
        for raw in raw_paths {
            let norm = normalize_relative_ws_path(&raw).unwrap_or(raw);
            unique.insert(norm);
        }
        #[cfg(windows)]
        {
            let mut sorted_u16: Vec<Vec<u16>> = unique
                .into_iter()
                .map(|s| s.encode_utf16().collect())
                .collect();
            let mut sort_err = false;
            sorted_u16.sort_by(|a, b| {
                if sort_err {
                    return std::cmp::Ordering::Equal;
                }
                match windows_compare_ordinal_ignore_case(a, b) {
                    Ok(ord) => ord,
                    Err(_) => {
                        sort_err = true;
                        std::cmp::Ordering::Equal
                    }
                }
            });
            if sort_err {
                return Self {
                    suppress_all: true,
                    sorted_u16: Vec::new(),
                };
            }
            let mut dedup_err = false;
            sorted_u16.dedup_by(|a, b| {
                if dedup_err {
                    return false;
                }
                match windows_compare_ordinal_ignore_case(a, b) {
                    Ok(ord) => ord == std::cmp::Ordering::Equal,
                    Err(_) => {
                        dedup_err = true;
                        false
                    }
                }
            });
            if dedup_err {
                return Self {
                    suppress_all: true,
                    sorted_u16: Vec::new(),
                };
            }
            Self {
                suppress_all: false,
                sorted_u16,
            }
        }
        #[cfg(not(windows))]
        {
            Self {
                suppress_all: false,
                paths: unique,
            }
        }
    }

    fn is_active(&self) -> bool {
        #[cfg(windows)]
        {
            self.suppress_all || !self.sorted_u16.is_empty()
        }
        #[cfg(not(windows))]
        {
            self.suppress_all || !self.paths.is_empty()
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        #[cfg(windows)]
        {
            self.sorted_u16.len()
        }
        #[cfg(not(windows))]
        {
            self.paths.len()
        }
    }

    fn contains(&self, path: &str) -> bool {
        self.contains_counted(path).0
    }

    fn contains_counted(&self, path: &str) -> (bool, usize) {
        if self.suppress_all {
            return (true, 0);
        }
        #[cfg(windows)]
        {
            if self.sorted_u16.is_empty() {
                return (false, 0);
            }
            let norm_path = normalize_relative_ws_path(path);
            let lhs = norm_path.as_deref().unwrap_or(path);
            let path_u16: Vec<u16> = lhs.encode_utf16().collect();
            let mut comparisons = 0usize;
            let mut cmp_err = false;
            let found = self.sorted_u16.binary_search_by(|entry| {
                comparisons += 1;
                if cmp_err {
                    return std::cmp::Ordering::Equal;
                }
                match windows_compare_ordinal_ignore_case(entry, &path_u16) {
                    Ok(ord) => ord,
                    Err(_) => {
                        cmp_err = true;
                        std::cmp::Ordering::Equal
                    }
                }
            });
            (cmp_err || found.is_ok(), comparisons)
        }
        #[cfg(not(windows))]
        {
            if self.paths.is_empty() {
                return (false, 0);
            }
            let norm_path = normalize_relative_ws_path(path);
            let lhs = norm_path.as_deref().unwrap_or(path);
            (self.paths.contains(lhs), 1)
        }
    }
}

fn redact_member_report_paths(m: &mut MemberReport, redacted: &RedactedPathIndex) {
    if redacted.contains(&m.path) {
        m.path = REDACTED_EXTERNAL_LOCATOR.to_owned();
    }
    if let Some(sc) = &mut m.sidecar {
        if redacted.contains(&sc.target_path) {
            sc.target_path = REDACTED_EXTERNAL_LOCATOR.to_owned();
        }
        if let Some(ing) = &mut sc.ingestion {
            if redacted.contains(&ing.source_of_truth_path) {
                ing.source_of_truth_path = REDACTED_EXTERNAL_LOCATOR.to_owned();
            }
            if let Some(dp) = ing
                .declared_source_path
                .as_mut()
                .filter(|p| redacted.contains(p))
            {
                *dp = REDACTED_EXTERNAL_LOCATOR.to_owned();
            }
            if let Some(cp) = ing
                .content
                .as_mut()
                .and_then(|c| c.path.as_mut())
                .filter(|p| redacted.contains(p))
            {
                *cp = REDACTED_EXTERNAL_LOCATOR.to_owned();
            }
        }
    }
}

fn normalize_relative_ws_path(path: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop()?;
        } else {
            parts.push(seg);
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

fn hash_reader_bounded(reader: impl io::Read, max_bytes: u64) -> Result<(String, u64)> {
    use io::Read;
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    let mut limited = reader.take(
        max_bytes
            .checked_add(1)
            .context("probe byte limit overflow")?,
    );
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = limited.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n as u64)
            .context("probe byte count overflow")?;
        ensure!(total <= max_bytes, "probe target exceeds size limit");
        hasher.update(&buf[..n]);
    }
    Ok((format!("{:x}", hasher.finalize()), total))
}

fn hash_probe_bounded(file: &mut fs::File) -> Result<(String, u64)> {
    let before = file.metadata()?;
    let len_before = before.len();
    ensure!(
        len_before <= MAX_PROBE_BYTES,
        "probe target exceeds size limit"
    );
    let modified_before = before.modified()?;
    let (digest, total) = hash_reader_bounded(&mut *file, MAX_PROBE_BYTES)?;
    let after = file.metadata()?;
    ensure!(
        total == len_before && after.len() == len_before && after.modified()? == modified_before,
        "probe target changed during hash"
    );
    Ok((digest, total))
}

fn probe_local_file(base_root: Option<&Path>, raw_path: &str) -> RawProbeOutcome {
    let resolved = match walk_local_file(base_root, raw_path) {
        WalkOutcome::NotLocal => return RawProbeOutcome::NotLocal,
        WalkOutcome::Missing => return RawProbeOutcome::Missing,
        WalkOutcome::Unreachable => return RawProbeOutcome::Unreachable,
        WalkOutcome::Ready(p) => p,
    };
    let mut file = match files::file(&resolved) {
        Ok(f) => f,
        Err(_) => return RawProbeOutcome::Unreachable,
    };
    #[cfg(windows)]
    let final_path = {
        let actual = match verify_windows_handle_path(&file, &resolved) {
            Ok(a) => a,
            Err(_) => return RawProbeOutcome::Unreachable,
        };
        match check_unexpected_ads(&resolved) {
            Ok(false) => (),
            Ok(true) | Err(_) => return RawProbeOutcome::Unreachable,
        }
        PathBuf::from(actual)
    };
    #[cfg(not(windows))]
    let final_path = resolved;

    let extent_before = match files::extent(&file) {
        Ok(e) => e,
        Err(_) => return RawProbeOutcome::Unreachable,
    };
    let (digest, logical_bytes) = match hash_probe_bounded(&mut file) {
        Ok(res) => res,
        Err(_) => return RawProbeOutcome::Unreachable,
    };
    let extent_after = match files::extent(&file) {
        Ok(e) => e,
        Err(_) => return RawProbeOutcome::Unreachable,
    };
    let len_after = match file.metadata() {
        Ok(m) => m.len(),
        Err(_) => return RawProbeOutcome::Unreachable,
    };
    if extent_after.identity != extent_before.identity || len_after != logical_bytes {
        return RawProbeOutcome::Unreachable;
    }
    RawProbeOutcome::Read {
        digest,
        logical_bytes,
        identity: extent_before.identity,
        final_path,
    }
}

fn classify_copy_probe(
    outcome: &RawProbeOutcome,
    expected_digest: &str,
    expected_bytes: u64,
    manifest_bytes: Option<u64>,
) -> Availability {
    match outcome {
        RawProbeOutcome::NotLocal => Availability::NotProbed,
        RawProbeOutcome::Missing => Availability::ProbedMissing,
        RawProbeOutcome::Unreachable => Availability::ProbedUnreachable,
        RawProbeOutcome::Read {
            digest,
            logical_bytes,
            ..
        } => {
            if digest != expected_digest {
                Availability::ProbedDigestMismatch
            } else if *logical_bytes != expected_bytes
                || manifest_bytes.is_some_and(|exp| *logical_bytes != exp)
            {
                Availability::ProbedSizeMismatch
            } else {
                Availability::ProbedPresent
            }
        }
    }
}

fn read_verified_receipt_bytes(path: &Path) -> Result<Vec<u8>> {
    let raw = path.to_str().context("receipt path is not UTF-8")?;
    let cwd = if classify_locator(raw) == LocatorKind::LocalRelative {
        Some(std::env::current_dir()?)
    } else {
        None
    };
    let resolved = match walk_local_file(cwd.as_deref(), raw) {
        WalkOutcome::Ready(p) => p,
        _ => bail!("receipt path unavailable"),
    };
    let file = files::file(&resolved)?;
    #[cfg(windows)]
    {
        let _ = verify_windows_handle_path(&file, &resolved)?;
        ensure!(
            !check_unexpected_ads(&resolved)?,
            "unexpected ADS on receipt"
        );
    }
    let meta = file.metadata()?;
    ensure!(meta.len() <= MAX_RECEIPT_BYTES, "receipt oversized");
    files::read_bounded(file, MAX_RECEIPT_BYTES)
}

fn validate_preservation_receipt(receipt: &PreservationReceipt) -> bool {
    if receipt.schema != PRESERVATION_RECEIPT_SCHEMA
        || !is_slug(&receipt.ref_id)
        || receipt.locator.trim().is_empty()
        || receipt.locator.len() > MAX_LOCATOR_LEN
        || receipt.locator.chars().any(char::is_control)
        || !files::is_hash(&receipt.digest)
        || parse_rfc3339_utc(&receipt.observed_at).is_none()
        || !(1..=MAX_COPIES).contains(&receipt.copies.len())
        || !is_slug(&receipt.recovery.method)
        || matches!(receipt.recovery.method.as_str(), "none" | "untested")
        || !files::is_hash(&receipt.recovery.restored_sha256)
    {
        return false;
    }
    let mut copy_ids = BTreeSet::new();
    let mut norm_locators = Vec::with_capacity(receipt.copies.len());
    for copy in &receipt.copies {
        if !is_slug(&copy.id)
            || !copy_ids.insert(copy.id.as_str())
            || !is_valid_copy_locator(&copy.locator)
            || !is_slug(&copy.provider)
            || !is_slug(&copy.administrative_domain)
            || !is_slug(&copy.storage_class)
            || parse_rfc3339_utc(&copy.retained_until).is_none()
            || !files::is_hash(&copy.read_back_sha256)
        {
            return false;
        }
        norm_locators.push(normalize_locator_for_collision(&copy.locator));
    }
    check_member_name_collisions(norm_locators.iter().map(String::as_str)).is_ok()
}

enum ReceiptLoadOutcome {
    Absent,
    Contradicted,
    Bound(Box<PreservationReceipt>),
}

#[derive(Debug, PartialEq, Eq)]
enum ReceiptRedactionScan {
    Complete(Vec<String>),
    Incomplete,
}

/// Complete, duplicate-key-preserving scan of bounded receipt JSON bytes for privacy redaction.
/// Walks the entire JSON document via a streaming `serde::de::Visitor` (no `Value` map that drops
/// earlier duplicate keys, and no entry-count cap that could silently truncate). Records every
/// string value under `"locator"` or `"path"` keys as well as direct string elements inside
/// `"copies"` arrays. Returns `Incomplete` on any parse error, recursion limit, or trailing data
/// so callers fail closed and suppress path-bearing report output.
fn extract_receipt_copy_locators_for_redaction(bytes: &[u8]) -> ReceiptRedactionScan {
    use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
    use std::fmt;

    struct ScanSeed<'a> {
        out: &'a mut Vec<String>,
        collect_direct: bool,
        collect_subtree: bool,
        in_copies: bool,
    }

    impl<'de> DeserializeSeed<'de> for ScanSeed<'_> {
        type Value = ();

        fn deserialize<D: de::Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> std::result::Result<(), D::Error> {
            deserializer.deserialize_any(ScanVisitor {
                out: self.out,
                collect_direct: self.collect_direct,
                collect_subtree: self.collect_subtree,
                in_copies: self.in_copies,
            })
        }
    }

    struct ScanVisitor<'a> {
        out: &'a mut Vec<String>,
        collect_direct: bool,
        collect_subtree: bool,
        in_copies: bool,
    }

    impl<'de> Visitor<'de> for ScanVisitor<'_> {
        type Value = ();

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("any JSON value")
        }

        fn visit_bool<E: de::Error>(self, _: bool) -> std::result::Result<(), E> {
            Ok(())
        }

        fn visit_i64<E: de::Error>(self, _: i64) -> std::result::Result<(), E> {
            Ok(())
        }

        fn visit_u64<E: de::Error>(self, _: u64) -> std::result::Result<(), E> {
            Ok(())
        }

        fn visit_f64<E: de::Error>(self, _: f64) -> std::result::Result<(), E> {
            Ok(())
        }

        fn visit_unit<E: de::Error>(self) -> std::result::Result<(), E> {
            Ok(())
        }

        fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<(), E> {
            if self.collect_direct || self.collect_subtree {
                self.out.push(v.to_owned());
            }
            Ok(())
        }

        fn visit_string<E: de::Error>(self, v: String) -> std::result::Result<(), E> {
            if self.collect_direct || self.collect_subtree {
                self.out.push(v);
            }
            Ok(())
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<(), A::Error> {
            while seq
                .next_element_seed(ScanSeed {
                    out: &mut *self.out,
                    collect_direct: self.collect_subtree || self.in_copies,
                    collect_subtree: self.collect_subtree,
                    in_copies: self.in_copies,
                })?
                .is_some()
            {}
            Ok(())
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<(), A::Error> {
            while let Some(key) = map.next_key::<String>()? {
                let child_in_copies = self.in_copies || key == "copies";
                let child_collect_subtree =
                    self.collect_subtree || key == "locator" || key == "path";
                map.next_value_seed(ScanSeed {
                    out: &mut *self.out,
                    collect_direct: child_collect_subtree,
                    collect_subtree: child_collect_subtree,
                    in_copies: child_in_copies,
                })?;
            }
            Ok(())
        }
    }

    let mut out = Vec::new();
    let mut de = serde_json::Deserializer::from_slice(bytes);
    if (ScanSeed {
        out: &mut out,
        collect_direct: false,
        collect_subtree: false,
        in_copies: false,
    })
    .deserialize(&mut de)
    .is_err()
        || de.end().is_err()
    {
        return ReceiptRedactionScan::Incomplete;
    }
    ReceiptRedactionScan::Complete(out)
}

fn load_and_bind_receipt(
    path: &Path,
    ext_ref: &ExternalRef,
) -> (ReceiptLoadOutcome, ReceiptRedactionScan) {
    let Ok(bytes) = read_verified_receipt_bytes(path) else {
        return (
            ReceiptLoadOutcome::Contradicted,
            ReceiptRedactionScan::Incomplete,
        );
    };
    let copy_scan = extract_receipt_copy_locators_for_redaction(&bytes);
    let (Some(expected_digest), Some(expected_pin)) = (
        ext_ref.digest.as_deref(),
        ext_ref.probe_receipt_sha256.as_deref(),
    ) else {
        return (ReceiptLoadOutcome::Contradicted, copy_scan);
    };
    if files::hash(&bytes) != expected_pin {
        return (ReceiptLoadOutcome::Contradicted, copy_scan);
    }
    let Ok(unique) = serde_json::from_slice::<crate::json::Unique>(&bytes) else {
        return (ReceiptLoadOutcome::Contradicted, copy_scan);
    };
    if !unique.0.is_object() {
        return (ReceiptLoadOutcome::Contradicted, copy_scan);
    }
    let Ok(receipt) = serde_json::from_value::<PreservationReceipt>(unique.0) else {
        return (ReceiptLoadOutcome::Contradicted, copy_scan);
    };
    if !validate_preservation_receipt(&receipt) {
        return (ReceiptLoadOutcome::Contradicted, copy_scan);
    }
    if receipt.ref_id != ext_ref.id
        || receipt.locator != ext_ref.locator
        || receipt.digest != expected_digest
        || ext_ref.logical_bytes.is_some_and(|b| receipt.bytes != b)
    {
        return (ReceiptLoadOutcome::Contradicted, copy_scan);
    }
    let claims_ok = receipt
        .copies
        .iter()
        .all(|c| c.read_back_sha256 == expected_digest && c.read_back_bytes == receipt.bytes)
        && receipt.recovery.restored_sha256 == expected_digest
        && receipt.recovery.restored_bytes == receipt.bytes;
    if !claims_ok {
        return (ReceiptLoadOutcome::Contradicted, copy_scan);
    }
    (ReceiptLoadOutcome::Bound(Box::new(receipt)), copy_scan)
}

struct CopyProbeObs {
    active: bool,
    retained_until: String,
    retained_until_epoch: i64,
    administrative_domain: String,
    contradicted: bool,
    corroborated_identity: Option<(u64, u64)>,
}

struct AssuranceSummary {
    assurance: Assurance,
    copies_active: usize,
    copies_active_domains: usize,
    copies_corroborated: usize,
    copies_corroborated_storage_identities: usize,
    earliest_retained_until: Option<String>,
}

fn summarize_external_ref_assurance(
    primary_availability: Availability,
    receipt_bound: bool,
    receipt_contradicted: bool,
    copies: &[CopyProbeObs],
) -> AssuranceSummary {
    let copies_active = copies.iter().filter(|c| c.active).count();
    let active_domains: BTreeSet<&str> = copies
        .iter()
        .filter(|c| c.active)
        .map(|c| c.administrative_domain.as_str())
        .collect();
    let copies_active_domains = active_domains.len();
    let earliest_retained_until = copies
        .iter()
        .filter(|c| c.active)
        .min_by_key(|c| c.retained_until_epoch)
        .map(|c| c.retained_until.clone());

    let any_copy_contradicted = copies.iter().any(|c| c.contradicted);
    let mut corroborated_identities = BTreeSet::new();
    let mut corroborated_volumes = BTreeSet::new();
    for id in copies
        .iter()
        .filter(|c| c.active)
        .filter_map(|c| c.corroborated_identity)
    {
        if corroborated_identities.insert(id) {
            corroborated_volumes.insert(id.0);
        }
    }
    let copies_corroborated = corroborated_identities.len();
    let copies_corroborated_storage_identities = corroborated_volumes.len();

    let primary_contradicted = matches!(
        primary_availability,
        Availability::ProbedDigestMismatch | Availability::ProbedSizeMismatch
    );

    let assurance = if receipt_contradicted || primary_contradicted || any_copy_contradicted {
        Assurance::Contradicted
    } else if !receipt_bound {
        Assurance::Insufficient
    } else if copies_active == 0 {
        Assurance::Expired
    } else if copies_active_domains < 2 {
        Assurance::Insufficient
    } else if copies_corroborated >= 2 && copies_corroborated_storage_identities >= 2 {
        Assurance::IndependentCorroborated
    } else if copies_corroborated >= 1 {
        Assurance::Corroborated
    } else {
        Assurance::Attested
    };

    AssuranceSummary {
        assurance,
        copies_active,
        copies_active_domains,
        copies_corroborated,
        copies_corroborated_storage_identities,
        earliest_retained_until,
    }
}

struct ExternalEvalContext<'a> {
    root: &'a Path,
    root_final: &'a str,
    probe_external: bool,
    a09_active: bool,
    receipts: &'a BTreeMap<String, PathBuf>,
    eval_time: Option<(i64, &'a str, ExpiryBasis)>,
}

fn evaluate_external_ref(
    ctx: &ExternalEvalContext<'_>,
    r: &ExternalRef,
) -> (ExternalRefReport, ReceiptRedactionScan) {
    let report_locator = report_external_locator(&r.locator);
    if !ctx.a09_active {
        return (
            ExternalRefReport {
                id: r.id.clone(),
                locator: report_locator,
                role: r.role.clone(),
                required: r.required,
                reason: ReasonCode::ExternalUnprobed,
                hash_alg: r.hash_alg,
                expected_digest: r.digest.clone(),
                expected_bytes: r.logical_bytes,
                probe_receipt_sha256: r.probe_receipt_sha256.clone(),
                primary_availability: None,
                assurance: None,
                receipt_observed_at: None,
                evaluated_at: None,
                expiry_basis: None,
                copies_total: None,
                copies_active: None,
                copies_active_domains: None,
                copies_corroborated: None,
                copies_corroborated_storage_identities: None,
                earliest_retained_until: None,
            },
            ReceiptRedactionScan::Complete(Vec::new()),
        );
    }

    let raw_primary = if ctx.probe_external {
        probe_local_file(Some(ctx.root), &r.locator)
    } else {
        RawProbeOutcome::NotLocal
    };

    let receipt_supplied = ctx.receipts.contains_key(&r.id);
    let (receipt_outcome, receipt_scan) = match ctx.receipts.get(&r.id) {
        Some(path) => load_and_bind_receipt(path, r),
        None => (
            ReceiptLoadOutcome::Absent,
            ReceiptRedactionScan::Complete(Vec::new()),
        ),
    };
    let bound_receipt = match &receipt_outcome {
        ReceiptLoadOutcome::Bound(rec) => Some(rec.as_ref()),
        ReceiptLoadOutcome::Absent | ReceiptLoadOutcome::Contradicted => None,
    };
    let receipt_contradicted = matches!(receipt_outcome, ReceiptLoadOutcome::Contradicted);

    // Primary availability depends strictly on manifest declarations plus live probe;
    // receipt byte claims never alter primary availability or unit completeness.
    let (primary_availability, primary_identity, primary_observed_bytes) = match &raw_primary {
        RawProbeOutcome::NotLocal => (Availability::NotProbed, None, None),
        RawProbeOutcome::Missing => (Availability::ProbedMissing, None, None),
        RawProbeOutcome::Unreachable => (Availability::ProbedUnreachable, None, None),
        RawProbeOutcome::Read {
            digest,
            logical_bytes,
            identity,
            ..
        } => {
            if r.digest.as_deref().is_some_and(|exp| digest != exp) {
                (
                    Availability::ProbedDigestMismatch,
                    None,
                    Some(*logical_bytes),
                )
            } else if r.logical_bytes.is_some_and(|exp| *logical_bytes != exp) {
                (Availability::ProbedSizeMismatch, None, Some(*logical_bytes))
            } else {
                (
                    Availability::ProbedPresent,
                    Some(*identity),
                    Some(*logical_bytes),
                )
            }
        }
    };

    let receipt_size_contradicts_primary = bound_receipt
        .is_some_and(|rec| primary_observed_bytes.is_some_and(|obs_bytes| obs_bytes != rec.bytes));

    let reason = match primary_availability {
        Availability::NotProbed => ReasonCode::ExternalUnprobed,
        Availability::ProbedPresent => ReasonCode::Ok,
        Availability::ProbedMissing => {
            if r.required {
                ReasonCode::MissingRequiredMember
            } else {
                ReasonCode::MissingOptionalMember
            }
        }
        Availability::ProbedDigestMismatch => ReasonCode::HashMismatch,
        Availability::ProbedSizeMismatch => ReasonCode::SizeMismatch,
        Availability::ProbedUnreachable => ReasonCode::UnresolvableRef,
    };

    let mut copy_obs = Vec::new();
    let mut probed_ws_copy_paths: Vec<String> = Vec::new();
    if let (Some(receipt), Some((eval_epoch, _, _))) = (bound_receipt, ctx.eval_time) {
        for copy in &receipt.copies {
            let retained_until_epoch = parse_rfc3339_utc(&copy.retained_until).unwrap_or(i64::MIN);
            let active = retained_until_epoch > eval_epoch;
            let (contradicted, corroborated_identity) = if ctx.probe_external {
                let raw_copy = probe_local_file(None, &copy.locator);
                if let RawProbeOutcome::Read { final_path, .. } = &raw_copy
                    && let Some(rel) =
                        workspace_relative_from_candidate(final_path, ctx.root, ctx.root_final)
                {
                    probed_ws_copy_paths.push(rel);
                }
                let copy_avail =
                    classify_copy_probe(&raw_copy, &receipt.digest, receipt.bytes, r.logical_bytes);
                match (copy_avail, raw_copy) {
                    (Availability::ProbedDigestMismatch | Availability::ProbedSizeMismatch, _) => {
                        (true, None)
                    }
                    (
                        Availability::ProbedPresent,
                        RawProbeOutcome::Read {
                            identity,
                            final_path,
                            ..
                        },
                    ) => {
                        #[cfg(windows)]
                        let corroborated_id = {
                            let outside_workspace =
                                !is_same_or_inside_root(&final_path, ctx.root, ctx.root_final);
                            // An unknown primary identity never proves copy distinctness.
                            let distinct_from_primary =
                                primary_identity.is_some_and(|pid| pid != identity);
                            if outside_workspace && distinct_from_primary {
                                Some(identity)
                            } else {
                                None
                            }
                        };
                        #[cfg(not(windows))]
                        let corroborated_id = {
                            // Non-Windows targets lack a dependency-free local-vs-network mount
                            // check; retain availability probing and tamper contradiction checks,
                            // but withhold local corroboration so assurance caps at ATTESTED.
                            let _ = (&final_path, identity, primary_identity);
                            None
                        };
                        (false, corroborated_id)
                    }
                    _ => (false, None),
                }
            } else {
                (false, None)
            };
            copy_obs.push(CopyProbeObs {
                active,
                retained_until: copy.retained_until.clone(),
                retained_until_epoch,
                administrative_domain: copy.administrative_domain.clone(),
                contradicted,
                corroborated_identity,
            });
        }
    }

    let summary = summarize_external_ref_assurance(
        primary_availability,
        bound_receipt.is_some(),
        receipt_contradicted || receipt_size_contradicts_primary,
        &copy_obs,
    );

    // Lexical redaction never issues filesystem metadata/open calls on copy locators;
    // handle-resolved paths are collected above only when `--probe-external` opted in.
    let redaction_scan = match receipt_scan {
        ReceiptRedactionScan::Complete(raw_copy_locators) => {
            let ws_base = ws_lexical_base(ctx.root, ctx.root_final);
            let mut seen_raw: HashSet<&str> = HashSet::new();
            let mut ws_copy_paths: Vec<String> = raw_copy_locators
                .iter()
                .filter(|loc| seen_raw.insert(loc.as_str()))
                .filter_map(|loc| {
                    workspace_relative_if_inside_lexical(
                        loc,
                        Some(ws_base),
                        ctx.root,
                        ctx.root_final,
                    )
                })
                .collect();
            ws_copy_paths.extend(probed_ws_copy_paths);
            ReceiptRedactionScan::Complete(ws_copy_paths)
        }
        ReceiptRedactionScan::Incomplete => ReceiptRedactionScan::Incomplete,
    };

    (
        ExternalRefReport {
            id: r.id.clone(),
            locator: report_locator,
            role: r.role.clone(),
            required: r.required,
            reason,
            hash_alg: r.hash_alg,
            expected_digest: r.digest.clone(),
            expected_bytes: r.logical_bytes,
            probe_receipt_sha256: r.probe_receipt_sha256.clone(),
            primary_availability: Some(primary_availability),
            assurance: Some(summary.assurance),
            receipt_observed_at: bound_receipt.map(|rec| rec.observed_at.clone()),
            evaluated_at: if receipt_supplied {
                ctx.eval_time.map(|(_, ts, _)| ts.to_owned())
            } else {
                None
            },
            expiry_basis: if receipt_supplied {
                ctx.eval_time.map(|(_, _, basis)| basis)
            } else {
                None
            },
            copies_total: Some(bound_receipt.map_or(0, |rec| rec.copies.len())),
            copies_active: Some(summary.copies_active),
            copies_active_domains: Some(summary.copies_active_domains),
            copies_corroborated: Some(summary.copies_corroborated),
            copies_corroborated_storage_identities: Some(
                summary.copies_corroborated_storage_identities,
            ),
            earliest_retained_until: summary.earliest_retained_until,
        },
        redaction_scan,
    )
}

fn evaluate_preservation(
    external_refs: &[ExternalRefReport],
    any_evaluation_requested: bool,
) -> PreservationSection {
    if !any_evaluation_requested {
        return default_preservation();
    }
    let required: Vec<&ExternalRefReport> = external_refs.iter().filter(|r| r.required).collect();
    if required.is_empty() {
        return PreservationSection {
            status: PreservationStatus::NotEvaluated,
            authority: "EXTERNAL_STORE_EVIDENCE_ONLY".to_owned(),
            note: "No required external references declared; optional references never upgrade preservation."
                .to_owned(),
        };
    }
    let any_unpreserved = required.iter().any(|r| {
        matches!(
            r.assurance.unwrap_or(Assurance::Insufficient),
            Assurance::Contradicted | Assurance::Expired
        ) || matches!(
            r.primary_availability.unwrap_or(Availability::NotProbed),
            Availability::ProbedMissing
                | Availability::ProbedDigestMismatch
                | Availability::ProbedSizeMismatch
        )
    });
    if any_unpreserved {
        return PreservationSection {
            status: PreservationStatus::Unpreserved,
            authority: "EXTERNAL_STORE_EVIDENCE_ONLY".to_owned(),
            note: "Required external reference preservation is contradicted, expired, or primary verification failed."
                .to_owned(),
        };
    }
    if required
        .iter()
        .all(|r| r.assurance == Some(Assurance::IndependentCorroborated))
    {
        return PreservationSection {
            status: PreservationStatus::VerifiedExact,
            authority: "EXTERNAL_STORE_EVIDENCE_ONLY".to_owned(),
            note: "All required external references have multi-domain, independently corroborated copies; this is not a retirement authorization."
                .to_owned(),
        };
    }
    if required.iter().any(|r| {
        matches!(
            r.assurance,
            Some(Assurance::Corroborated | Assurance::IndependentCorroborated)
        )
    }) {
        return PreservationSection {
            status: PreservationStatus::PartiallyPreserved,
            authority: "EXTERNAL_STORE_EVIDENCE_ONLY".to_owned(),
            note: "At least one required external reference is locally corroborated, but independent multi-volume corroboration is incomplete."
                .to_owned(),
        };
    }
    PreservationSection {
        status: PreservationStatus::NotEvaluated,
        authority: "EXTERNAL_STORE_EVIDENCE_ONLY".to_owned(),
        note: "External preservation evidence did not establish local corroboration for required references."
            .to_owned(),
    }
}

pub fn check(
    workspace: &Path,
    manifest_override: Option<&Path>,
    options: &CheckOptions,
) -> Result<UnitReport> {
    if options.as_of.is_some() && options.receipts.is_empty() {
        bail!("AS_OF_REQUIRES_RECEIPT: --as-of requires at least one --receipt");
    }
    let eval_time_owned = if options.receipts.is_empty() {
        None
    } else if let Some(as_of) = &options.as_of {
        let epoch = parse_rfc3339_utc(as_of)
            .context("INVALID_AS_OF: expected RFC3339Z timestamp YYYY-MM-DDTHH:MM:SSZ")?;
        Some((epoch, as_of.clone(), ExpiryBasis::AsOfArgument))
    } else {
        let epoch = current_utc_epoch_secs()?;
        Some((epoch, format_rfc3339_utc(epoch), ExpiryBasis::SystemClock))
    };

    reject_unc_or_device_root(workspace)?;
    let root = files::directory(workspace)
        .map_err(|_| anyhow::anyhow!("WORKSPACE_UNAVAILABLE: workspace directory unavailable"))?;
    reject_unc_or_device_root(&root)?;
    let root_final = normalized_root_string(&root)
        .map_err(|_| anyhow::anyhow!("WORKSPACE_UNAVAILABLE: workspace root handle failed"))?;
    let volume_serial = root_volume_serial(&root)
        .map_err(|_| anyhow::anyhow!("WORKSPACE_UNAVAILABLE: workspace volume lookup failed"))?;
    let inv = inventory::inspect_with_policy(&root, &BTreeMap::new(), &[])
        .map_err(|_| anyhow::anyhow!("WORKSPACE_UNAVAILABLE: workspace inventory failed"))?;
    let workspace_id = inv.id.clone();
    let workspace_snapshot = inv.snapshot.clone();

    let (manifest_source, manifest_path_in_root, loaded) = match manifest_override {
        Some(path) => {
            let (manifest, digest) = UnitManifest::load_with_hash(path)?;
            let canonical_manifest = path.canonicalize().ok();
            let rel_in_root = canonical_manifest
                .as_deref()
                .filter(|p| files::same_or_inside(p, &root))
                .and_then(|p| inventory::relative(&root, p).ok());
            (
                ManifestSource::ExplicitPath,
                rel_in_root,
                Some((manifest, digest)),
            )
        }
        None => {
            let default_path = root.join(DEFAULT_MANIFEST_NAME);
            if files::missing(&default_path).map_err(|_| {
                anyhow::anyhow!("MANIFEST_UNAVAILABLE: cannot stat default manifest")
            })? {
                (ManifestSource::Absent, None, None)
            } else {
                let (manifest, digest) = UnitManifest::load_with_hash(&default_path)?;
                (
                    ManifestSource::DefaultInWorkspace,
                    Some(DEFAULT_MANIFEST_NAME.to_owned()),
                    Some((manifest, digest)),
                )
            }
        }
    };

    let mut inventory_issues = classify_inventory_issues(&inv.issues);
    let unreadable_paths_count = inventory_issues
        .iter()
        .filter(|i| i.category == InventoryIssueCategory::Unreadable)
        .count();
    let skipped_reparse_count = inventory_issues
        .iter()
        .filter(|i| i.category == InventoryIssueCategory::SkippedReparse)
        .count();

    let Some((manifest, manifest_sha256)) = loaded else {
        if !options.receipts.is_empty() {
            bail!("RECEIPT_REF_UNKNOWN: --receipt ref id does not match a declared external ref");
        }
        let unlisted_extras: Vec<UnlistedExtra> = inv
            .entries
            .iter()
            .map(|e| UnlistedExtra {
                path: e.path.clone(),
                filter: e.filter.to_owned(),
                logical_bytes: e.logical_bytes,
                sha256: e.sha256.clone(),
            })
            .collect();
        let unlisted_candidate_count = unlisted_extras
            .iter()
            .filter(|e| e.filter == "candidate")
            .count();
        let preservation = default_preservation();
        let retirement = default_retirement();
        let completeness_status = CompletenessStatus::Unverifiable;
        let disposition = compute_disposition(completeness_status, preservation.status);
        return Ok(UnitReport {
            schema: REPORT_SCHEMA.to_owned(),
            workspace_id,
            workspace_snapshot,
            root_volume_serial: volume_serial,
            manifest_source,
            manifest_sha256: None,
            unit_id: None,
            unit_kind: None,
            root_binding_status: RootBindingStatus::Unbound,
            extras_policy: None,
            completeness: CompletenessSection {
                status: completeness_status,
                required_members_status: RequiredMembersStatus::NotEvaluated,
                authority: "MANIFEST_AND_LIVE_INVENTORY_ONLY".to_owned(),
                reasons: Vec::new(),
                members_total: 0,
                members_verified: 0,
                required_total: 0,
                required_verified: 0,
                required_failed: 0,
                optional_total: 0,
                optional_verified: 0,
                optional_missing: 0,
                optional_failed: 0,
                drift_count: 0,
                external_refs_total: 0,
                external_refs_unprobed: 0,
                unlisted_extras_count: unlisted_extras.len(),
                unlisted_candidate_count,
                extras_verification: ExtrasVerificationStatus::NotEvaluated,
                unreadable_paths_count,
                skipped_reparse_count,
            },
            preservation,
            retirement,
            disposition,
            members: Vec::new(),
            external_refs: Vec::new(),
            unlisted_extras,
            inventory_issues,
        });
    };

    let root_binding_status = match &manifest.root_binding {
        None => RootBindingStatus::Unbound,
        Some(binding) => {
            let id_ok = binding
                .root_id
                .as_deref()
                .is_none_or(|expected| expected == workspace_id);
            let serial_ok = binding
                .volume_serial
                .is_none_or(|expected| volume_serial == Some(expected));
            if id_ok && serial_ok {
                RootBindingStatus::BoundMatch
            } else {
                RootBindingStatus::BoundMismatch
            }
        }
    };

    let inv_by_path: BTreeMap<&str, &inventory::Entry> =
        inv.entries.iter().map(|e| (e.path.as_str(), e)).collect();

    let mut hashed_bytes = 0u64;
    let mut member_reports: BTreeMap<String, MemberReport> = BTreeMap::new();
    let mut opened_identities: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut alias_decls: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut verified_digests: BTreeMap<String, String> = BTreeMap::new();

    for (path, spec) in &manifest.members {
        alias_decls.insert(path.clone(), spec.allow_hardlink_alias_of.clone());
        let filter = inv_by_path.get(path.as_str()).map(|e| e.filter.to_owned());
        let report = match open_verified_member(&root, &root_final, path) {
            OpenOutcome::Missing => {
                let (status, reason) = if spec.required {
                    (
                        MemberStatus::MissingRequired,
                        ReasonCode::MissingRequiredMember,
                    )
                } else {
                    (
                        MemberStatus::MissingOptional,
                        ReasonCode::MissingOptionalMember,
                    )
                };
                MemberReport {
                    path: path.clone(),
                    role: spec.role.clone(),
                    required: spec.required,
                    status,
                    reason,
                    hash_alg: spec.hash_alg,
                    expected_sha256: spec.digest.clone(),
                    observed_sha256: None,
                    expected_bytes: spec.logical_bytes,
                    observed_bytes: None,
                    filter,
                    file_identity: None,
                    sidecar: None,
                }
            }
            OpenOutcome::Failed(reason) => MemberReport {
                path: path.clone(),
                role: spec.role.clone(),
                required: spec.required,
                status: MemberStatus::Broken,
                reason,
                hash_alg: spec.hash_alg,
                expected_sha256: spec.digest.clone(),
                observed_sha256: None,
                expected_bytes: spec.logical_bytes,
                observed_bytes: None,
                filter,
                file_identity: None,
                sidecar: None,
            },
            OpenOutcome::Opened {
                mut file,
                logical_bytes,
                identity,
            } => {
                opened_identities.insert(path.clone(), identity);
                match hash_member_bounded(&mut file, logical_bytes, &mut hashed_bytes) {
                    Ok(digest) => {
                        verified_digests.insert(path.clone(), digest.clone());
                        let (status, reason) = if spec
                            .logical_bytes
                            .is_some_and(|expected| expected != logical_bytes)
                        {
                            (MemberStatus::Mismatch, ReasonCode::SizeMismatch)
                        } else if digest != spec.digest {
                            (MemberStatus::Mismatch, ReasonCode::HashMismatch)
                        } else {
                            (MemberStatus::Verified, ReasonCode::Ok)
                        };
                        MemberReport {
                            path: path.clone(),
                            role: spec.role.clone(),
                            required: spec.required,
                            status,
                            reason,
                            hash_alg: spec.hash_alg,
                            expected_sha256: spec.digest.clone(),
                            observed_sha256: Some(digest),
                            expected_bytes: spec.logical_bytes,
                            observed_bytes: Some(logical_bytes),
                            filter,
                            file_identity: Some([identity.0, identity.1]),
                            sidecar: None,
                        }
                    }
                    Err(_) => MemberReport {
                        path: path.clone(),
                        role: spec.role.clone(),
                        required: spec.required,
                        status: MemberStatus::Broken,
                        reason: ReasonCode::UnresolvableRef,
                        hash_alg: spec.hash_alg,
                        expected_sha256: spec.digest.clone(),
                        observed_sha256: None,
                        expected_bytes: spec.logical_bytes,
                        observed_bytes: Some(logical_bytes),
                        filter,
                        file_identity: Some([identity.0, identity.1]),
                        sidecar: None,
                    },
                }
            }
        };
        member_reports.insert(path.clone(), report);
    }

    // Hard-link alias collision enforcement across all opened declared members.
    let collisions = find_hardlink_collisions(&opened_identities, &alias_decls);
    for path in collisions {
        if let Some(report) = member_reports.get_mut(&path) {
            report.status = MemberStatus::Broken;
            report.reason = ReasonCode::HardlinkAliasCollision;
        }
    }

    // Sidecar hash binding, sticky opaque taint gate, and optional declarative ingestion.
    // Never apply sidecar-binding failures to absent members: an absent optional
    // sidecar must remain MISSING_OPTIONAL_MEMBER (COMPLETE_MISSING_OPTIONAL), and
    // an absent required sidecar must remain MISSING_REQUIRED_MEMBER.
    // Evaluate all taint decisions and sidecar reports against the immutable pre-sidecar
    // member table before mutating any member report so results are order-independent.
    let taint_decisions: BTreeMap<&str, bool> = manifest
        .members
        .iter()
        .filter_map(|(path, spec)| {
            let sc = spec.sidecar_of.as_ref()?;
            let target_spec = manifest.members.get(&sc.path);
            let tainted = if sc.ingest.is_some() {
                is_sidecar_chain_tainted(
                    &manifest.members,
                    path,
                    spec.opaque,
                    &sc.path,
                    true,
                    |m| {
                        (
                            m.opaque,
                            m.sidecar_of
                                .as_ref()
                                .map(|s| (s.path.as_str(), s.ingest.is_some())),
                        )
                    },
                )
            } else {
                is_sidecar_tainted(
                    path,
                    &sc.path,
                    spec.opaque,
                    target_spec.is_some_and(|t| t.opaque),
                    false,
                )
            };
            Some((path.as_str(), tainted))
        })
        .collect();

    type SidecarUpdate = (String, SidecarReport, Option<(MemberStatus, ReasonCode)>);
    let mut sidecar_updates: Vec<SidecarUpdate> = Vec::new();
    for (path, spec) in &manifest.members {
        let Some(sc) = &spec.sidecar_of else {
            continue;
        };
        if matches!(
            member_reports.get(path).map(|r| r.status),
            Some(MemberStatus::MissingRequired | MemberStatus::MissingOptional)
        ) {
            continue;
        }
        let target_spec = manifest.members.get(&sc.path);
        let tainted = taint_decisions.get(path.as_str()).copied().unwrap_or(false);
        let opted_in = has_valid_sidecar_opt_in(
            spec.opaque_opt_in.as_ref(),
            target_spec.and_then(|t| t.opaque_opt_in.as_ref()),
        );
        let report_target_path = if sc.ingest.is_some() {
            ingest_report_source_path(&sc.path).to_owned()
        } else {
            sc.path.clone()
        };

        let (sidecar_report, sidecar_failure) = if tainted && !opted_in {
            let ingestion = sc.ingest.as_ref().map(|_| {
                fail_ingestion(
                    SidecarIngestStatus::OpaqueTaintBlocked,
                    &report_target_path,
                    None,
                )
            });
            (
                SidecarReport {
                    target_path: report_target_path,
                    hash_alg: sc.hash_alg,
                    expected_digest: sc.digest.clone(),
                    observed_digest: None,
                    producer: sc.producer.clone(),
                    schema: sc.schema.clone(),
                    binding_status: SidecarBindingStatus::OpaqueTaintBlocked,
                    association_only: true,
                    ingestion,
                },
                Some((MemberStatus::Broken, ReasonCode::OpaqueTaintBlocked)),
            )
        } else {
            let source_obs = if let Some(observed_target_sha) = verified_digests.get(&sc.path) {
                let observed_bytes = member_reports.get(&sc.path).and_then(|r| r.observed_bytes);
                if observed_target_sha == &sc.digest {
                    SidecarSourceObs {
                        binding_status: SidecarBindingStatus::SourceHashBound,
                        observed_sha256: Some(observed_target_sha.clone()),
                        observed_bytes,
                        binding_failure: None,
                    }
                } else {
                    SidecarSourceObs {
                        binding_status: SidecarBindingStatus::SourceMismatch,
                        observed_sha256: Some(observed_target_sha.clone()),
                        observed_bytes,
                        binding_failure: Some((MemberStatus::Mismatch, ReasonCode::HashMismatch)),
                    }
                }
            } else {
                match open_verified_member(&root, &root_final, &sc.path) {
                    OpenOutcome::Missing => SidecarSourceObs {
                        binding_status: SidecarBindingStatus::SourceMissing,
                        observed_sha256: None,
                        observed_bytes: None,
                        binding_failure: Some((MemberStatus::Broken, ReasonCode::UnresolvableRef)),
                    },
                    OpenOutcome::Failed(reason) => SidecarSourceObs {
                        binding_status: SidecarBindingStatus::SourceUnresolvable,
                        observed_sha256: None,
                        observed_bytes: None,
                        binding_failure: Some((MemberStatus::Broken, reason)),
                    },
                    OpenOutcome::Opened {
                        mut file,
                        logical_bytes,
                        ..
                    } => match hash_member_bounded(&mut file, logical_bytes, &mut hashed_bytes) {
                        Ok(digest) if digest == sc.digest => SidecarSourceObs {
                            binding_status: SidecarBindingStatus::SourceHashBound,
                            observed_sha256: Some(digest),
                            observed_bytes: Some(logical_bytes),
                            binding_failure: None,
                        },
                        Ok(digest) => SidecarSourceObs {
                            binding_status: SidecarBindingStatus::SourceMismatch,
                            observed_sha256: Some(digest),
                            observed_bytes: Some(logical_bytes),
                            binding_failure: Some((
                                MemberStatus::Mismatch,
                                ReasonCode::HashMismatch,
                            )),
                        },
                        Err(_) => SidecarSourceObs {
                            binding_status: SidecarBindingStatus::SourceUnresolvable,
                            observed_sha256: None,
                            observed_bytes: None,
                            binding_failure: Some((
                                MemberStatus::Broken,
                                ReasonCode::UnresolvableRef,
                            )),
                        },
                    },
                }
            };

            let (ingestion, final_failure) = if let Some(ingest_spec) = &sc.ingest {
                let ctx = IngestContext {
                    root: &root,
                    root_final: &root_final,
                    manifest_members: &manifest.members,
                    member_reports: &member_reports,
                };
                let (ing_rep, ing_fail) =
                    ingest_sidecar_document(&ctx, path, sc, ingest_spec, &source_obs);
                (Some(ing_rep), ing_fail.or(source_obs.binding_failure))
            } else {
                (None, source_obs.binding_failure)
            };

            (
                SidecarReport {
                    target_path: report_target_path,
                    hash_alg: sc.hash_alg,
                    expected_digest: sc.digest.clone(),
                    observed_digest: source_obs.observed_sha256,
                    producer: sc.producer.clone(),
                    schema: sc.schema.clone(),
                    binding_status: source_obs.binding_status,
                    association_only: true,
                    ingestion,
                },
                final_failure,
            )
        };

        sidecar_updates.push((path.clone(), sidecar_report, sidecar_failure));
    }

    for (path, sidecar_report, sidecar_failure) in sidecar_updates {
        if let Some(report) = member_reports.get_mut(&path) {
            report.sidecar = Some(sidecar_report);
            if let Some((status, reason)) = sidecar_failure {
                // Opaque taint and privacy gates always override; preserve existing primary
                // member failures otherwise.
                if report.reason == ReasonCode::Ok
                    || matches!(
                        reason,
                        ReasonCode::OpaqueTaintBlocked | ReasonCode::SidecarPrivacyBlocked
                    )
                {
                    report.status = status;
                    report.reason = reason;
                }
            }
        }
    }

    let ref_by_id: BTreeMap<&str, &ExternalRef> = manifest
        .external_refs
        .iter()
        .map(|r| (r.id.as_str(), r))
        .collect();
    for ref_id in options.receipts.keys() {
        let Some(ext_ref) = ref_by_id.get(ref_id.as_str()) else {
            bail!("RECEIPT_REF_UNKNOWN: --receipt ref id does not match a declared external ref");
        };
        if ext_ref.digest.is_none() || ext_ref.probe_receipt_sha256.is_none() {
            bail!(
                "RECEIPT_REF_UNPINNED: --receipt requires external_ref digest and probe_receipt_sha256"
            );
        }
    }

    let any_preservation_eval = options.probe_external || !options.receipts.is_empty();
    let mut redacted_ws_paths: Vec<String> = Vec::new();
    let cwd_for_receipts = if options.receipts.values().any(|p| {
        p.to_str()
            .is_some_and(|raw| classify_locator(raw) == LocatorKind::LocalRelative)
    }) {
        std::env::current_dir().ok()
    } else {
        None
    };
    for receipt_path in options.receipts.values() {
        if let Some(raw) = receipt_path.to_str() {
            let cwd = if classify_locator(raw) == LocatorKind::LocalRelative {
                cwd_for_receipts.as_deref()
            } else {
                None
            };
            if let Some(rel) = workspace_relative_if_inside_lexical(raw, cwd, &root, &root_final) {
                redacted_ws_paths.push(rel);
            }
        }
    }

    let eval_ctx = ExternalEvalContext {
        root: &root,
        root_final: &root_final,
        probe_external: options.probe_external,
        a09_active: any_preservation_eval,
        receipts: &options.receipts,
        eval_time: eval_time_owned
            .as_ref()
            .map(|(epoch, ts, basis)| (*epoch, ts.as_str(), *basis)),
    };
    let mut suppress_all_paths = false;
    let mut external_refs: Vec<ExternalRefReport> =
        Vec::with_capacity(manifest.external_refs.len());
    for r in &manifest.external_refs {
        let (rep, scan) = evaluate_external_ref(&eval_ctx, r);
        external_refs.push(rep);
        match scan {
            ReceiptRedactionScan::Complete(ws_copies) => redacted_ws_paths.extend(ws_copies),
            ReceiptRedactionScan::Incomplete => suppress_all_paths = true,
        }
    }

    let redacted_index = RedactedPathIndex::build(redacted_ws_paths, suppress_all_paths);
    if redacted_index.is_active() {
        for issue in &mut inventory_issues {
            if redacted_index.contains(&issue.path) {
                issue.path = REDACTED_EXTERNAL_LOCATOR.to_owned();
            }
        }
        let ws_base = ws_lexical_base(&root, &root_final);
        for er in &mut external_refs {
            if redacted_index.suppress_all
                || workspace_relative_if_inside_lexical(
                    &er.locator,
                    Some(ws_base),
                    &root,
                    &root_final,
                )
                .is_some_and(|norm| redacted_index.contains(&norm))
            {
                er.locator = REDACTED_EXTERNAL_LOCATOR.to_owned();
            }
        }
    }

    let unlisted_extras: Vec<UnlistedExtra> = inv
        .entries
        .iter()
        .filter(|e| {
            !manifest.members.contains_key(&e.path)
                && manifest_path_in_root.as_deref() != Some(e.path.as_str())
        })
        .map(|e| UnlistedExtra {
            path: if redacted_index.contains(&e.path) {
                REDACTED_EXTERNAL_LOCATOR.to_owned()
            } else {
                e.path.clone()
            },
            filter: e.filter.to_owned(),
            logical_bytes: e.logical_bytes,
            sha256: e.sha256.clone(),
        })
        .collect();

    let unlisted_candidate_count = unlisted_extras
        .iter()
        .filter(|e| e.filter == "candidate")
        .count();

    let mut members: Vec<MemberReport> = member_reports.into_values().collect();
    if redacted_index.is_active() {
        for m in &mut members {
            redact_member_report_paths(m, &redacted_index);
        }
    }
    let mut reasons = BTreeSet::new();
    let mut members_verified = 0usize;
    let mut required_total = 0usize;
    let mut required_verified = 0usize;
    let mut required_failed = 0usize;
    let mut optional_total = 0usize;
    let mut optional_verified = 0usize;
    let mut optional_missing = 0usize;
    let mut optional_failed = 0usize;
    let mut drift_count = 0usize;
    let mut has_broken_ref = root_binding_status == RootBindingStatus::BoundMismatch;

    if root_binding_status == RootBindingStatus::BoundMismatch {
        reasons.insert(ReasonCode::RootBindingMismatch);
    }

    for m in &members {
        if m.required {
            required_total += 1;
        } else {
            optional_total += 1;
        }
        if m.reason == ReasonCode::Ok {
            members_verified += 1;
            if m.required {
                required_verified += 1;
            } else {
                optional_verified += 1;
            }
        } else {
            reasons.insert(m.reason);
            if matches!(
                m.reason,
                ReasonCode::HashMismatch
                    | ReasonCode::SizeMismatch
                    | ReasonCode::SidecarSourceStale
                    | ReasonCode::SidecarContentMismatch
            ) {
                drift_count += 1;
            }
            if matches!(
                m.reason,
                ReasonCode::UnresolvableRef
                    | ReasonCode::OpaqueTaintBlocked
                    | ReasonCode::HardlinkAliasCollision
                    | ReasonCode::PathAliasMismatch
                    | ReasonCode::UnexpectedAds
                    | ReasonCode::SidecarOversized
                    | ReasonCode::SidecarDuplicateKeys
                    | ReasonCode::SidecarUnknownSchema
                    | ReasonCode::SidecarMalformed
                    | ReasonCode::SidecarPrivacyBlocked
                    | ReasonCode::SidecarSourcePathMismatch
                    | ReasonCode::SidecarContentMissing
                    | ReasonCode::SidecarContentUnresolvable
            ) {
                has_broken_ref = true;
            }
            if m.required {
                required_failed += 1;
            } else {
                optional_failed += 1;
                if m.reason == ReasonCode::MissingOptionalMember {
                    optional_missing += 1;
                }
            }
        }
    }

    let mut external_refs_unprobed = 0usize;
    let mut required_external_unprobed = false;
    let mut required_external_missing = false;
    let mut required_external_broken = false;
    let mut optional_external_missing = false;
    for er in &external_refs {
        if er.reason != ReasonCode::Ok {
            reasons.insert(er.reason);
        }
        match er.primary_availability.unwrap_or(Availability::NotProbed) {
            Availability::ProbedPresent => (),
            Availability::NotProbed => {
                external_refs_unprobed += 1;
                if er.required {
                    required_external_unprobed = true;
                }
            }
            Availability::ProbedMissing => {
                if er.required {
                    required_external_missing = true;
                } else {
                    optional_external_missing = true;
                }
            }
            Availability::ProbedDigestMismatch
            | Availability::ProbedSizeMismatch
            | Availability::ProbedUnreachable => {
                has_broken_ref = true;
                if er.required {
                    required_external_broken = true;
                }
            }
        }
    }

    let extras_verification = evaluate_extras_verification(
        manifest.extras_policy,
        unlisted_extras.len(),
        unlisted_candidate_count,
        unreadable_paths_count,
        skipped_reparse_count,
    );
    match extras_verification {
        ExtrasVerificationStatus::NotEstablishedUnreadable => {
            reasons.insert(ReasonCode::InventoryEnumerationIncomplete);
        }
        ExtrasVerificationStatus::NotEstablishedSkippedReparse => {
            reasons.insert(ReasonCode::UnlistedReparseSkipped);
        }
        ExtrasVerificationStatus::Established
        | ExtrasVerificationStatus::Violated
        | ExtrasVerificationStatus::NotEvaluated => (),
    }

    let completeness_status = if has_broken_ref {
        CompletenessStatus::BrokenRef
    } else if required_failed > 0 || required_external_unprobed || required_external_missing {
        CompletenessStatus::IncompleteMissingRequired
    } else if extras_verification == ExtrasVerificationStatus::Violated {
        CompletenessStatus::IncompleteUndeclaredExtras
    } else if matches!(
        extras_verification,
        ExtrasVerificationStatus::NotEstablishedUnreadable
            | ExtrasVerificationStatus::NotEstablishedSkippedReparse
    ) {
        CompletenessStatus::Unverifiable
    } else if optional_failed > 0 || optional_external_missing {
        CompletenessStatus::CompleteMissingOptional
    } else {
        CompletenessStatus::Complete
    };

    let required_members_status = if required_failed == 0
        && !required_external_unprobed
        && !required_external_missing
        && !required_external_broken
        && root_binding_status != RootBindingStatus::BoundMismatch
    {
        RequiredMembersStatus::AllRequiredVerified
    } else {
        RequiredMembersStatus::RequiredIncomplete
    };

    let preservation = evaluate_preservation(&external_refs, any_preservation_eval);
    let retirement = default_retirement();
    let disposition = compute_disposition(completeness_status, preservation.status);

    Ok(UnitReport {
        schema: REPORT_SCHEMA.to_owned(),
        workspace_id,
        workspace_snapshot,
        root_volume_serial: volume_serial,
        manifest_source,
        manifest_sha256: Some(manifest_sha256),
        unit_id: Some(manifest.id),
        unit_kind: Some(manifest.kind),
        root_binding_status,
        extras_policy: Some(manifest.extras_policy),
        completeness: CompletenessSection {
            status: completeness_status,
            required_members_status,
            authority: "MANIFEST_AND_LIVE_INVENTORY_ONLY".to_owned(),
            reasons: reasons.into_iter().collect(),
            members_total: members.len(),
            members_verified,
            required_total,
            required_verified,
            required_failed,
            optional_total,
            optional_verified,
            optional_missing,
            optional_failed,
            drift_count,
            external_refs_total: external_refs.len(),
            external_refs_unprobed,
            unlisted_extras_count: unlisted_extras.len(),
            unlisted_candidate_count,
            extras_verification,
            unreadable_paths_count,
            skipped_reparse_count,
        },
        preservation,
        retirement,
        disposition,
        members,
        external_refs,
        unlisted_extras,
        inventory_issues,
    })
}

pub fn generate_manifest(
    spec_path: &Path,
    workspace: &Path,
    bind_root: bool,
) -> Result<UnitManifest> {
    let spec = UnitSpec::load(spec_path)?;
    let root = open_workspace_root(workspace)?;
    let root_final = normalized_root_string(&root)?;
    let volume_serial = root_volume_serial(&root)?;
    let workspace_id = inventory::root_id(&root);

    let mut hashed_bytes = 0u64;
    let mut sealed_members: BTreeMap<String, MemberSpec> = BTreeMap::new();
    let mut opened_identities: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut alias_decls: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut sealed_digests: BTreeMap<String, String> = BTreeMap::new();

    for (path, decl) in &spec.members {
        match open_verified_member(&root, &root_final, path) {
            OpenOutcome::Missing => {
                ensure!(
                    !decl.required,
                    "MISSING_REQUIRED_MEMBER: required deliverable absent while sealing: {path}"
                );
                continue;
            }
            OpenOutcome::Failed(reason) => {
                bail!("{:?}: cannot seal declared member {path}", reason);
            }
            OpenOutcome::Opened {
                mut file,
                logical_bytes,
                identity,
            } => {
                let digest = hash_member_bounded(&mut file, logical_bytes, &mut hashed_bytes)?;
                opened_identities.insert(path.clone(), identity);
                alias_decls.insert(path.clone(), decl.allow_hardlink_alias_of.clone());
                sealed_digests.insert(path.clone(), digest.clone());
                sealed_members.insert(
                    path.clone(),
                    MemberSpec {
                        role: decl.role.clone(),
                        required: decl.required,
                        hash_alg: decl.hash_alg,
                        digest,
                        logical_bytes: Some(logical_bytes),
                        opaque: decl.opaque,
                        opaque_opt_in: decl.opaque_opt_in.clone(),
                        allow_hardlink_alias_of: decl.allow_hardlink_alias_of.clone(),
                        sidecar_of: None,
                    },
                );
            }
        }
    }

    let collisions = find_hardlink_collisions(&opened_identities, &alias_decls);
    ensure!(
        collisions.is_empty(),
        "HARDLINK_ALIAS_COLLISION: undeclared hard-link alias while sealing"
    );

    // Seal sidecar bindings (with opaque taint check and zero content parsing).
    for (path, decl) in &spec.members {
        let Some(sc) = &decl.sidecar_of else {
            continue;
        };
        if !sealed_members.contains_key(path) {
            continue;
        }
        let target_decl = spec.members.get(&sc.path);
        let tainted = if sc.ingest.is_some() {
            is_sidecar_chain_tainted(&spec.members, path, decl.opaque, &sc.path, true, |m| {
                (
                    m.opaque,
                    m.sidecar_of
                        .as_ref()
                        .map(|s| (s.path.as_str(), s.ingest.is_some())),
                )
            })
        } else {
            is_sidecar_tainted(
                path,
                &sc.path,
                decl.opaque,
                target_decl.is_some_and(|t| t.opaque),
                false,
            )
        };
        let opted_in = has_valid_sidecar_opt_in(
            decl.opaque_opt_in.as_ref(),
            target_decl.and_then(|t| t.opaque_opt_in.as_ref()),
        );
        ensure!(
            !tainted || opted_in,
            "OPAQUE_TAINT_BLOCKED: sidecar target requires explicit local opaque_opt_in"
        );
        let target_digest = if let Some(d) = sealed_digests.get(&sc.path) {
            d.clone()
        } else {
            match open_verified_member(&root, &root_final, &sc.path) {
                OpenOutcome::Opened {
                    mut file,
                    logical_bytes,
                    ..
                } => hash_member_bounded(&mut file, logical_bytes, &mut hashed_bytes)?,
                OpenOutcome::Missing => {
                    bail!(
                        "UNRESOLVABLE_REF: sidecar target missing while sealing: {}",
                        sc.path
                    );
                }
                OpenOutcome::Failed(reason) => {
                    bail!("{:?}: cannot seal sidecar target {}", reason, sc.path);
                }
            }
        };
        if let Some(member) = sealed_members.get_mut(path) {
            member.sidecar_of = Some(SidecarBinding {
                path: sc.path.clone(),
                hash_alg: sc.hash_alg,
                digest: target_digest,
                producer: sc.producer.clone(),
                schema: sc.schema.clone(),
                ingest: sc.ingest.clone(),
            });
        }
    }

    let root_binding = if bind_root {
        Some(RootBinding {
            root_id: Some(workspace_id),
            volume_serial,
        })
    } else {
        None
    };

    let manifest = UnitManifest {
        schema: MANIFEST_SCHEMA.to_owned(),
        id: spec.id,
        kind: spec.kind,
        root_binding,
        extras_policy: spec.extras_policy,
        members: sealed_members,
        external_refs: spec.external_refs,
    };
    // Run the exact loader validation rules at authoring time.
    manifest.validate()?;
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const ALL_COMPLETENESS: [CompletenessStatus; 6] = [
        CompletenessStatus::Complete,
        CompletenessStatus::CompleteMissingOptional,
        CompletenessStatus::IncompleteMissingRequired,
        CompletenessStatus::IncompleteUndeclaredExtras,
        CompletenessStatus::BrokenRef,
        CompletenessStatus::Unverifiable,
    ];

    const ALL_PRESERVATION: [PreservationStatus; 4] = [
        PreservationStatus::NotEvaluated,
        PreservationStatus::Unpreserved,
        PreservationStatus::PartiallyPreserved,
        PreservationStatus::VerifiedExact,
    ];

    fn collect_bool_keys(value: &Value, prefix: &str, out: &mut Vec<String>) {
        match value {
            Value::Object(map) => {
                for (k, v) in map {
                    let path = if prefix.is_empty() {
                        k.clone()
                    } else {
                        format!("{prefix}.{k}")
                    };
                    if v.is_boolean() {
                        out.push(path);
                    } else {
                        collect_bool_keys(v, &path, out);
                    }
                }
            }
            Value::Array(items) => {
                for (idx, item) in items.iter().enumerate() {
                    collect_bool_keys(item, &format!("{prefix}[{idx}]"), out);
                }
            }
            _ => (),
        }
    }

    #[test]
    fn cartesian_status_separation_invariant_and_no_boolean_verdicts() {
        for c in ALL_COMPLETENESS {
            for p in ALL_PRESERVATION {
                let d = compute_disposition(c, p);
                // (1) Completeness != Complete NEVER emits PreservedComplete.
                if c != CompletenessStatus::Complete {
                    assert_ne!(d, Disposition::PreservedComplete);
                }
                // (2) Preservation != VerifiedExact NEVER emits PreservedComplete.
                if p != PreservationStatus::VerifiedExact {
                    assert_ne!(d, Disposition::PreservedComplete);
                }
                // (3) Complete + NotEvaluated ALWAYS yields CompleteUnevaluated (never CompleteUnpreserved or PreservedComplete).
                if c == CompletenessStatus::Complete && p == PreservationStatus::NotEvaluated {
                    assert_eq!(d, Disposition::CompleteUnevaluated);
                }
                // (4) Missing optional maps to RetainedIncomplete, never CompleteUnevaluated or PreservedComplete.
                if c == CompletenessStatus::CompleteMissingOptional {
                    assert_eq!(d, Disposition::RetainedIncomplete);
                }
                // (5) Unverifiable always maps to UnverifiableRetain.
                if c == CompletenessStatus::Unverifiable {
                    assert_eq!(d, Disposition::UnverifiableRetain);
                }
            }
            // Offline unit-check always supplies NotEvaluated preservation and retirement.
            let offline_d = compute_disposition(c, default_preservation().status);
            assert_ne!(offline_d, Disposition::PreservedComplete);
            assert_ne!(offline_d, Disposition::CompleteUnpreserved);
            assert_eq!(default_retirement().status, RetirementStatus::NotEvaluated);
        }

        // Verify a serialized report has zero boolean fields anywhere in summary/status axes.
        let report = UnitReport {
            schema: REPORT_SCHEMA.to_owned(),
            workspace_id: "0".repeat(64),
            workspace_snapshot: "1".repeat(64),
            root_volume_serial: Some(12345),
            manifest_source: ManifestSource::ExplicitPath,
            manifest_sha256: Some("2".repeat(64)),
            unit_id: Some("unit-demo".to_owned()),
            unit_kind: Some("benchmark".to_owned()),
            root_binding_status: RootBindingStatus::Unbound,
            extras_policy: Some(ExtrasPolicy::ForbidCandidates),
            completeness: CompletenessSection {
                status: CompletenessStatus::Complete,
                required_members_status: RequiredMembersStatus::AllRequiredVerified,
                authority: "MANIFEST_AND_LIVE_INVENTORY_ONLY".to_owned(),
                reasons: Vec::new(),
                members_total: 1,
                members_verified: 1,
                required_total: 1,
                required_verified: 1,
                required_failed: 0,
                optional_total: 0,
                optional_verified: 0,
                optional_missing: 0,
                optional_failed: 0,
                drift_count: 0,
                external_refs_total: 0,
                external_refs_unprobed: 0,
                unlisted_extras_count: 0,
                unlisted_candidate_count: 0,
                extras_verification: ExtrasVerificationStatus::Established,
                unreadable_paths_count: 0,
                skipped_reparse_count: 0,
            },
            preservation: default_preservation(),
            retirement: default_retirement(),
            disposition: Disposition::CompleteUnevaluated,
            members: Vec::new(),
            external_refs: Vec::new(),
            unlisted_extras: Vec::new(),
            inventory_issues: Vec::new(),
        };
        let value = serde_json::to_value(&report).unwrap();
        let mut bool_keys = Vec::new();
        collect_bool_keys(&value, "", &mut bool_keys);
        assert!(
            bool_keys.is_empty(),
            "unexpected boolean keys in report: {bool_keys:?}"
        );
    }

    #[test]
    fn safe_unit_relative_rejects_windows_reserved_trailing_and_invalid_chars() {
        assert!(safe_unit_relative("report.json").is_ok());
        assert!(safe_unit_relative("run-1-A/verified.json").is_ok());
        assert!(safe_unit_relative("a/b/c.txt").is_ok());
        for bad in [
            "",
            "../escape.txt",
            "dir\\file.txt",
            "file.txt:hidden",
            "trailing.",
            "trailing ",
            "dir/CON",
            "dir/con.txt",
            "CON .txt",
            "NUL   .json",
            "nul.json",
            "COM0",
            "COM0.txt",
            "COM1",
            "COM\u{00B9}.txt",
            "com\u{00B2}.log",
            "COM\u{00B3}",
            "LPT0.txt",
            "LPT\u{00B9}.txt",
            "LPT\u{00B2}.txt",
            "lpt\u{00B3}.txt",
            "lpt9.log",
            "CONIN$",
            "CONOUT$.txt",
            "bad<char>.txt",
            "bad|pipe.txt",
            "wild*card.txt",
            "quest?mark.txt",
        ] {
            assert!(
                safe_unit_relative(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn manifest_loader_rejects_unknown_fields_missing_digest_and_case_fold_collisions() {
        let digest = "a".repeat(64);
        // Unknown field rejected
        let unknown = format!(
            r#"{{"schema":"wed-unit/1","id":"u1","kind":"k1","extra":true,"members":{{"a.txt":{{"digest":"{digest}"}}}}}}"#
        );
        assert!(files::parse_json::<UnitManifest>(unknown.as_bytes()).is_err());

        // Missing digest rejected
        let no_digest = r#"{"schema":"wed-unit/1","id":"u1","kind":"k1","members":{"a.txt":{"role":"report","required":true}}}"#;
        assert!(files::parse_json::<UnitManifest>(no_digest.as_bytes()).is_err());

        // Case-fold collision rejected (ASCII and Windows Unicode ordinal equivalence)
        let case_fold = format!(
            r#"{{"schema":"wed-unit/1","id":"u1","kind":"k1","members":{{"Report.json":{{"digest":"{digest}"}},"report.json":{{"digest":"{digest}"}}}}}}"#
        );
        let parsed: UnitManifest = files::parse_json(case_fold.as_bytes()).unwrap();
        let err = parsed.validate().unwrap_err().to_string();
        assert!(err.contains("CASE_FOLD_COLLISION"), "{err}");

        // Unicode Final_Sigma pair: AΣ-1.txt vs Aσ-1.txt have distinct Rust to_lowercase()
        // ("aς-1.txt" vs "aσ-1.txt") yet collide on Windows NTFS / CompareStringOrdinal.
        let unicode_fold = format!(
            r#"{{"schema":"wed-unit/1","id":"u1","kind":"k1","members":{{"A\u03a3-1.txt":{{"digest":"{digest}"}},"A\u03c3-1.txt":{{"digest":"{digest}"}}}}}}"#
        );
        let parsed: UnitManifest = files::parse_json(unicode_fold.as_bytes()).unwrap();
        let err = parsed.validate().unwrap_err().to_string();
        assert!(err.contains("CASE_FOLD_COLLISION"), "{err}");

        // UnitSpec loader enforces the exact same Windows case-fold collision rule.
        let spec_fold = r#"{"schema":"wed-unit-spec/1","id":"u1","kind":"k1","members":{"A\u03a3-1.txt":{},"A\u03c3-1.txt":{}}}"#;
        let parsed_spec: UnitSpec = files::parse_json(spec_fold.as_bytes()).unwrap();
        let err = parsed_spec.validate().unwrap_err().to_string();
        assert!(err.contains("CASE_FOLD_COLLISION"), "{err}");

        // Empty root_binding rejected
        let empty_rb = format!(
            r#"{{"schema":"wed-unit/1","id":"u1","kind":"k1","root_binding":{{}},"members":{{"a.txt":{{"digest":"{digest}"}}}}}}"#
        );
        let parsed: UnitManifest = files::parse_json(empty_rb.as_bytes()).unwrap();
        assert!(parsed.validate().is_err());

        // Required external_ref without digest rejected
        let req_ext = format!(
            r#"{{"schema":"wed-unit/1","id":"u1","kind":"k1","members":{{"a.txt":{{"digest":"{digest}"}}}},"external_refs":[{{"id":"ext1","locator":"../other/file.py","required":true}}]}}"#
        );
        let parsed: UnitManifest = files::parse_json(req_ext.as_bytes()).unwrap();
        assert!(parsed.validate().is_err());
    }

    #[test]
    fn hardlink_collision_detector_distinguishes_collision_from_explicit_alias() {
        let mut ids = BTreeMap::new();
        ids.insert("a.txt".to_owned(), (100, 1));
        ids.insert("b.txt".to_owned(), (100, 1));
        ids.insert("c.txt".to_owned(), (100, 2));

        // No opt-in -> both collide
        let mut aliases = BTreeMap::new();
        aliases.insert("a.txt".to_owned(), None);
        aliases.insert("b.txt".to_owned(), None);
        aliases.insert("c.txt".to_owned(), None);
        let col = find_hardlink_collisions(&ids, &aliases);
        assert!(col.contains("a.txt") && col.contains("b.txt") && !col.contains("c.txt"));

        // Explicit opt-in b -> a -> clean
        aliases.insert("b.txt".to_owned(), Some("a.txt".to_owned()));
        assert!(find_hardlink_collisions(&ids, &aliases).is_empty());

        // Cyclic opt-in a <-> b -> collides
        aliases.insert("a.txt".to_owned(), Some("b.txt".to_owned()));
        let col = find_hardlink_collisions(&ids, &aliases);
        assert!(col.contains("a.txt") && col.contains("b.txt"));
    }

    #[test]
    fn unc_root_rejection_blocks_network_and_verbatim_unc_paths() {
        #[cfg(windows)]
        {
            for bad in [
                r"\\server\share\dir",
                r"\\localhost\C$\temp",
                r"\\?\UNC\server\share\dir",
                "//server/share/dir",
            ] {
                let err = reject_unc_or_device_root(Path::new(bad))
                    .unwrap_err()
                    .to_string();
                assert!(err.contains("UNC_ROOT_UNSUPPORTED"), "{bad}: {err}");
            }
            assert!(reject_unc_or_device_root(Path::new(r"C:\data\workspace")).is_ok());
            assert!(reject_unc_or_device_root(Path::new(r"\\?\C:\data\workspace")).is_ok());
        }
    }

    #[test]
    fn inventory_issue_classification_distinguishes_unreadable_from_skipped_reparse() {
        let mut raw = BTreeMap::new();
        raw.insert("locked".to_owned(), "UNREADABLE_DIRECTORY");
        raw.insert("junc".to_owned(), "LINK_OR_REPARSE_SKIPPED");
        raw.insert("deep/file.txt".to_owned(), "ALLOCATION_OR_OPEN_FAILED");

        let classified = classify_inventory_issues(&raw);
        let cat = |p: &str| classified.iter().find(|i| i.path == p).unwrap().category;
        assert_eq!(cat("locked"), InventoryIssueCategory::Unreadable);
        assert_eq!(cat("junc"), InventoryIssueCategory::SkippedReparse);
        assert_eq!(cat("deep/file.txt"), InventoryIssueCategory::EntryReadIssue);

        // Unreadable subtree prevents establishing both forbid_all and forbid_candidates
        assert_eq!(
            evaluate_extras_verification(ExtrasPolicy::ForbidAll, 0, 0, 1, 0),
            ExtrasVerificationStatus::NotEstablishedUnreadable
        );
        assert_eq!(
            evaluate_extras_verification(ExtrasPolicy::ForbidCandidates, 0, 0, 1, 0),
            ExtrasVerificationStatus::NotEstablishedUnreadable
        );
        assert_eq!(
            evaluate_extras_verification(ExtrasPolicy::Allow, 0, 0, 1, 0),
            ExtrasVerificationStatus::Established
        );

        // Deliberately skipped reparse point is distinct from unreadable:
        // blocks forbid_all with its own status, does not falsely claim unreadable on forbid_candidates
        assert_eq!(
            evaluate_extras_verification(ExtrasPolicy::ForbidAll, 0, 0, 0, 1),
            ExtrasVerificationStatus::NotEstablishedSkippedReparse
        );
        assert_eq!(
            evaluate_extras_verification(ExtrasPolicy::ForbidCandidates, 0, 0, 0, 1),
            ExtrasVerificationStatus::Established
        );
        assert_eq!(
            evaluate_extras_verification(ExtrasPolicy::Allow, 0, 0, 0, 1),
            ExtrasVerificationStatus::Established
        );
    }

    #[test]
    fn sidecar_ingestion_token_and_coverage_validators_enforce_bounds() {
        for ok_ver in ["2.15.0", "1.3.2-rc1", "0.9.1+cpu", "v1.7.4", "12.96"] {
            assert!(is_version_token(ok_ver), "expected valid version {ok_ver}");
        }
        let long_ver = "a".repeat(65);
        for bad_ver in ["", "..1", "1.0 beta", "1.0\n", "1.0;rm", long_ver.as_str()] {
            assert!(
                !is_version_token(bad_ver),
                "expected invalid version {bad_ver:?}"
            );
        }

        for ok_id in [
            "docling-layout-heron-v1",
            "mineru/magic-pdf-2.5",
            "whisper-large-v3-turbo",
            "ggml-large-v3:q5_0",
        ] {
            assert!(is_identity_token(ok_id), "expected valid identity {ok_id}");
        }
        let long_id = "m".repeat(97);
        for bad_id in [
            "",
            "../escape",
            "http://example.com/model",
            "model with space",
            "trailing/",
            long_id.as_str(),
        ] {
            assert!(
                !is_identity_token(bad_id),
                "expected invalid identity {bad_id:?}"
            );
        }

        for ok_mt in [
            "text/markdown",
            "text/plain",
            "application/json",
            "application/pdf",
            "audio/wav",
            "video/mp4",
        ] {
            assert!(
                is_media_type_token(ok_mt),
                "expected valid media type {ok_mt}"
            );
        }
        for bad_mt in [
            "",
            "text",
            "text/plain/extra",
            "TEXT/PLAIN",
            "text/plain; charset=utf-8",
        ] {
            assert!(
                !is_media_type_token(bad_mt),
                "expected invalid media type {bad_mt:?}"
            );
        }

        for ok_lang in ["en", "en-US", "pt-BR", "zh-Hans"] {
            assert!(is_language_tag(ok_lang), "expected valid lang {ok_lang}");
        }
        for bad_lang in ["", "e", "en--US", "en-", "en US", "123"] {
            assert!(
                !is_language_tag(bad_lang),
                "expected invalid lang {bad_lang:?}"
            );
        }

        for ok_media in ["mp4", "matroska", "h264", "aac", "pcm_s16le", "jpeg"] {
            assert!(is_media_token(ok_media), "expected valid media {ok_media}");
        }
        let long_media = "x".repeat(33);
        for bad_media in ["", "H264", "mp4 video", "bad..token", long_media.as_str()] {
            assert!(
                !is_media_token(bad_media),
                "expected invalid media {bad_media:?}"
            );
        }

        // Coverage invariants: FULL forbids limitations & partial counts; PARTIAL requires limitations;
        // METADATA_ONLY requires METADATA_ONLY limitation; processed <= total always enforced.
        let full_ok = SidecarCoverage {
            scope: CoverageScope::Full,
            pages_total: Some(4),
            pages_processed: Some(4),
            segments_total: None,
            segments_processed: None,
            duration_ms_total: None,
            duration_ms_processed: None,
            streams_total: None,
            streams_inspected: None,
            low_confidence_regions: None,
            truncated_bytes: None,
            limitations: Vec::new(),
        };
        assert!(validate_coverage(&full_ok));

        let mut full_with_gap = full_ok.clone();
        full_with_gap.pages_processed = Some(3);
        assert!(!validate_coverage(&full_with_gap));

        let mut full_with_limit = full_ok.clone();
        full_with_limit
            .limitations
            .push(CoverageLimitation::TruncatedOutput);
        assert!(!validate_coverage(&full_with_limit));

        let mut processed_gt_total = full_ok;
        processed_gt_total.pages_processed = Some(5);
        assert!(!validate_coverage(&processed_gt_total));

        let partial_no_code = SidecarCoverage {
            scope: CoverageScope::Partial,
            pages_total: Some(10),
            pages_processed: Some(5),
            segments_total: None,
            segments_processed: None,
            duration_ms_total: None,
            duration_ms_processed: None,
            streams_total: None,
            streams_inspected: None,
            low_confidence_regions: None,
            truncated_bytes: None,
            limitations: Vec::new(),
        };
        assert!(!validate_coverage(&partial_no_code));

        let mut partial_ok = partial_no_code;
        partial_ok
            .limitations
            .push(CoverageLimitation::PartialPages);
        assert!(validate_coverage(&partial_ok));

        let meta_missing_code = SidecarCoverage {
            scope: CoverageScope::MetadataOnly,
            pages_total: None,
            pages_processed: None,
            segments_total: None,
            segments_processed: None,
            duration_ms_total: None,
            duration_ms_processed: None,
            streams_total: Some(2),
            streams_inspected: Some(2),
            low_confidence_regions: None,
            truncated_bytes: None,
            limitations: Vec::new(),
        };
        assert!(!validate_coverage(&meta_missing_code));

        let mut meta_ok = meta_missing_code;
        meta_ok.limitations.push(CoverageLimitation::MetadataOnly);
        assert!(validate_coverage(&meta_ok));

        // SidecarIngestSpec max_bytes bounds
        assert!(validate_sidecar_ingest_spec(&SidecarIngestSpec::default()).is_ok());
        assert!(
            validate_sidecar_ingest_spec(&SidecarIngestSpec {
                expected_kind: Some(SidecarContentKind::Ocr),
                max_bytes: Some(0),
            })
            .is_err()
        );
        assert!(
            validate_sidecar_ingest_spec(&SidecarIngestSpec {
                expected_kind: None,
                max_bytes: Some(MAX_SIDECAR_BYTES + 1),
            })
            .is_err()
        );
        assert!(
            validate_sidecar_ingest_spec(&SidecarIngestSpec {
                expected_kind: Some(SidecarContentKind::DocumentParse),
                max_bytes: Some(MAX_SIDECAR_BYTES),
            })
            .is_ok()
        );
    }

    #[test]
    fn sidecar_ingestion_report_has_zero_boolean_fields() {
        let rep = SidecarIngestionReport {
            status: SidecarIngestStatus::IngestedPartial,
            authority: SidecarAuthority::AssociationOnlySourceIsTruth,
            source_of_truth_path: "scan.pdf".to_owned(),
            observed_source_sha256: Some("a".repeat(64)),
            declared_source_path: Some("scan.pdf".to_owned()),
            declared_source_sha256: Some("a".repeat(64)),
            document_schema: Some(SIDECAR_SCHEMA.to_owned()),
            extractor: Some(SidecarExtractor {
                producer: "mineru".to_owned(),
                version: "1.3.2".to_owned(),
                model: Some("paddleocr-v4".to_owned()),
                pipeline: Some("ocr-layout-v2".to_owned()),
            }),
            content: Some(SidecarContentReport {
                kind: SidecarContentKind::Ocr,
                path: Some("scan.ocr.txt".to_owned()),
                hash_alg: Some(HashAlg::Sha256),
                expected_sha256: Some("b".repeat(64)),
                observed_sha256: Some("b".repeat(64)),
                expected_bytes: Some(128),
                observed_bytes: Some(128),
                media_type: Some("text/plain".to_owned()),
                verification_status: ContentVerificationStatus::VerifiedMember,
            }),
            coverage: Some(SidecarCoverage {
                scope: CoverageScope::Partial,
                pages_total: Some(12),
                pages_processed: Some(8),
                segments_total: None,
                segments_processed: None,
                duration_ms_total: None,
                duration_ms_processed: None,
                streams_total: None,
                streams_inspected: None,
                low_confidence_regions: Some(3),
                truncated_bytes: None,
                limitations: vec![
                    CoverageLimitation::PartialPages,
                    CoverageLimitation::LowConfidenceRegions,
                ],
            }),
            metadata: Some(SidecarMetadata {
                languages: vec!["en".to_owned()],
                container: None,
                video_codec: None,
                audio_codec: None,
                mime_type: Some("application/pdf".to_owned()),
                width: None,
                height: None,
                sample_rate_hz: None,
                channels: None,
                page_count: Some(12),
                duration_ms: None,
            }),
        };
        let value = serde_json::to_value(&rep).unwrap();
        let mut bool_keys = Vec::new();
        collect_bool_keys(&value, "", &mut bool_keys);
        assert!(
            bool_keys.is_empty(),
            "unexpected boolean keys in SidecarIngestionReport: {bool_keys:?}"
        );
    }

    #[test]
    fn sidecar_correction_invariants_declared_source_taint_scope_and_optional_content_sha() {
        let digest = "a".repeat(64);
        let sidecar_digest = "b".repeat(64);

        // C1: ingest-enabled sidecar_of.path must be a declared member (manifest & spec)
        let undeclared_manifest = format!(
            r#"{{"schema":"wed-unit/1","id":"u1","kind":"k1","extras_policy":"allow","members":{{"doc.sidecar.json":{{"digest":"{sidecar_digest}","sidecar_of":{{"path":"undeclared.txt","digest":"{digest}","producer":"docling","schema":"wed-sidecar/1","ingest":{{}}}}}}}}}}"#
        );
        let parsed: UnitManifest = files::parse_json(undeclared_manifest.as_bytes()).unwrap();
        let err = parsed.validate().unwrap_err().to_string();
        assert!(
            err.contains("sidecar_of.path must name a declared member when ingest is enabled"),
            "{err}"
        );

        let undeclared_spec = r#"{"schema":"wed-unit-spec/1","id":"u1","kind":"k1","extras_policy":"allow","members":{"doc.sidecar.json":{"sidecar_of":{"path":"undeclared.txt","producer":"docling","schema":"wed-sidecar/1","ingest":{}}}}}"#;
        let parsed_spec: UnitSpec = files::parse_json(undeclared_spec.as_bytes()).unwrap();
        let err = parsed_spec.validate().unwrap_err().to_string();
        assert!(
            err.contains("sidecar_of.path must name a declared member when ingest is enabled"),
            "{err}"
        );

        // Non-ingest a07 binding to an undeclared path stays accepted by the manifest validator
        let legacy_manifest = format!(
            r#"{{"schema":"wed-unit/1","id":"u1","kind":"k1","extras_policy":"allow","members":{{"doc.sidecar.bin":{{"digest":"{sidecar_digest}","sidecar_of":{{"path":"undeclared.txt","digest":"{digest}","producer":"local_ocr","schema":"ocr/1"}}}}}}}}"#
        );
        let parsed_legacy: UnitManifest = files::parse_json(legacy_manifest.as_bytes()).unwrap();
        assert!(parsed_legacy.validate().is_ok());

        // C2: sidecar-path privacy taint applies only when ingest is enabled
        assert!(!is_sidecar_tainted(
            "config.json",
            "notes.md",
            false,
            false,
            false
        ));
        assert!(is_sidecar_tainted(
            "config.json",
            "notes.md",
            false,
            false,
            true
        ));
        assert!(is_sidecar_tainted(
            "notes.ocr.txt",
            "paper.pdf",
            false,
            false,
            false
        ));

        // C3: content.sha256 is optional iff content.path is None, and required when path is Some
        let make_doc = |path: Option<&str>, sha256: Option<&str>| SidecarDocument {
            schema: SIDECAR_SCHEMA.to_owned(),
            source: SidecarSourceRef {
                path: "clip.mp4".to_owned(),
                hash_alg: HashAlg::Sha256,
                sha256: digest.clone(),
                bytes: None,
            },
            extractor: SidecarExtractor {
                producer: "ffprobe".to_owned(),
                version: "7.1.0".to_owned(),
                model: None,
                pipeline: None,
            },
            content: SidecarContentRef {
                kind: SidecarContentKind::MediaMetadata,
                path: path.map(str::to_owned),
                hash_alg: HashAlg::Sha256,
                sha256: sha256.map(str::to_owned),
                bytes: None,
                media_type: None,
            },
            coverage: SidecarCoverage {
                scope: CoverageScope::MetadataOnly,
                pages_total: None,
                pages_processed: None,
                segments_total: None,
                segments_processed: None,
                duration_ms_total: None,
                duration_ms_processed: None,
                streams_total: None,
                streams_inspected: None,
                low_confidence_regions: None,
                truncated_bytes: None,
                limitations: vec![CoverageLimitation::MetadataOnly],
            },
            metadata: None,
        };
        assert!(validate_sidecar_document(
            &make_doc(None, None),
            "clip.mp4",
            "clip.ffprobe.json"
        ));
        assert!(validate_sidecar_document(
            &make_doc(None, Some(&sidecar_digest)),
            "clip.mp4",
            "clip.ffprobe.json"
        ));
        assert!(!validate_sidecar_document(
            &make_doc(None, Some("not-a-sha")),
            "clip.mp4",
            "clip.ffprobe.json"
        ));
        assert!(!validate_sidecar_document(
            &make_doc(Some("clip.meta.json"), None),
            "clip.mp4",
            "clip.ffprobe.json"
        ));
        assert!(validate_sidecar_document(
            &make_doc(Some("clip.meta.json"), Some(&sidecar_digest)),
            "clip.mp4",
            "clip.ffprobe.json"
        ));
    }

    #[test]
    fn sidecar_r2_chained_ingest_rejected_and_coverage_pairs_required() {
        let digest = "a".repeat(64);

        // F3: ingest-enabled sidecar targeting another sidecar is rejected in manifest & spec
        let chained_manifest = format!(
            r#"{{"schema":"wed-unit/1","id":"u1","kind":"k1","members":{{"paper.pdf":{{"digest":"{digest}"}},"z.json":{{"digest":"{digest}","sidecar_of":{{"path":"paper.pdf","digest":"{digest}","producer":"docling","schema":"wed-sidecar/1"}}}},"a.json":{{"digest":"{digest}","sidecar_of":{{"path":"z.json","digest":"{digest}","producer":"docling","schema":"wed-sidecar/1","ingest":{{}}}}}}}}}}"#
        );
        let parsed: UnitManifest = files::parse_json(chained_manifest.as_bytes()).unwrap();
        let err = parsed.validate().unwrap_err().to_string();
        assert!(
            err.contains("sidecar_of.path cannot target another sidecar when ingest is enabled"),
            "{err}"
        );

        let chained_spec = r#"{"schema":"wed-unit-spec/1","id":"u1","kind":"k1","members":{"paper.pdf":{},"z.json":{"sidecar_of":{"path":"paper.pdf","producer":"docling","schema":"wed-sidecar/1"}},"a.json":{"sidecar_of":{"path":"z.json","producer":"docling","schema":"wed-sidecar/1","ingest":{}}}}}"#;
        let parsed_spec: UnitSpec = files::parse_json(chained_spec.as_bytes()).unwrap();
        let err = parsed_spec.validate().unwrap_err().to_string();
        assert!(
            err.contains("sidecar_of.path cannot target another sidecar when ingest is enabled"),
            "{err}"
        );

        // F6: one-sided coverage counts are rejected for all four pairs and every scope
        let empty_cov =
            |scope: CoverageScope, limitations: Vec<CoverageLimitation>| SidecarCoverage {
                scope,
                pages_total: None,
                pages_processed: None,
                segments_total: None,
                segments_processed: None,
                duration_ms_total: None,
                duration_ms_processed: None,
                streams_total: None,
                streams_inspected: None,
                low_confidence_regions: None,
                truncated_bytes: None,
                limitations,
            };
        // Scope-only FULL remains valid (documented advisory limitation C4)
        assert!(validate_coverage(&empty_cov(CoverageScope::Full, vec![])));

        for (scope, lims) in [
            (CoverageScope::Full, vec![]),
            (
                CoverageScope::Partial,
                vec![CoverageLimitation::PartialPages],
            ),
            (
                CoverageScope::MetadataOnly,
                vec![CoverageLimitation::MetadataOnly],
            ),
        ] {
            let base = empty_cov(scope, lims);
            let mut c = base.clone();
            c.pages_total = Some(4);
            assert!(!validate_coverage(&c));
            let mut c = base.clone();
            c.pages_processed = Some(4);
            assert!(!validate_coverage(&c));
            let mut c = base.clone();
            c.segments_total = Some(10);
            assert!(!validate_coverage(&c));
            let mut c = base.clone();
            c.segments_processed = Some(10);
            assert!(!validate_coverage(&c));
            let mut c = base.clone();
            c.duration_ms_total = Some(5000);
            assert!(!validate_coverage(&c));
            let mut c = base.clone();
            c.duration_ms_processed = Some(5000);
            assert!(!validate_coverage(&c));
            let mut c = base.clone();
            c.streams_total = Some(2);
            assert!(!validate_coverage(&c));
            let mut c = base;
            c.streams_inspected = Some(2);
            assert!(!validate_coverage(&c));
        }

        // Complete pairs with processed < total are rejected for FULL
        let mut partial_pages_full = empty_cov(CoverageScope::Full, vec![]);
        partial_pages_full.pages_total = Some(5);
        partial_pages_full.pages_processed = Some(4);
        assert!(!validate_coverage(&partial_pages_full));

        let mut partial_streams_full = empty_cov(CoverageScope::Full, vec![]);
        partial_streams_full.streams_total = Some(2);
        partial_streams_full.streams_inspected = Some(1);
        assert!(!validate_coverage(&partial_streams_full));
    }

    #[test]
    fn rfc3339_utc_parser_enforces_strict_format_and_calendar_dates() {
        let epoch = parse_rfc3339_utc("1970-01-01T00:00:00Z").unwrap();
        assert_eq!(epoch, 0);
        assert_eq!(format_rfc3339_utc(epoch), "1970-01-01T00:00:00Z");

        for valid in [
            "2000-02-29T23:59:59Z",
            "2024-02-29T12:34:56Z",
            "2026-12-10T00:00:00Z",
            "2027-12-31T23:59:59Z",
        ] {
            let secs =
                parse_rfc3339_utc(valid).unwrap_or_else(|| panic!("expected valid: {valid}"));
            assert_eq!(format_rfc3339_utc(secs), valid);
        }

        assert!(
            parse_rfc3339_utc("2027-12-10T00:00:00Z").unwrap()
                > parse_rfc3339_utc("2026-12-10T00:00:00Z").unwrap()
        );

        for invalid in [
            "",
            "2026-12-10",
            "2026-12-10t00:00:00Z",
            "2026-12-10T00:00:00z",
            "2026-12-10 00:00:00Z",
            "2026-12-10T00:00:00+00:00",
            "2026-12-10T00:00:00.000Z",
            "2025-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-00-10T00:00:00Z",
            "2026-13-10T00:00:00Z",
            "2026-12-00T00:00:00Z",
            "2026-12-10T24:00:00Z",
            "2026-12-10T00:60:00Z",
            "2026-12-10T00:00:60Z",
        ] {
            assert!(
                parse_rfc3339_utc(invalid).is_none(),
                "expected invalid timestamp: {invalid:?}"
            );
        }
    }

    #[test]
    fn external_preservation_distinct_volumes_yields_verified_exact() {
        let eval_epoch = parse_rfc3339_utc("2026-12-10T00:00:00Z").unwrap();
        let make_copy = |domain: &str, retained: &str, id: Option<(u64, u64)>| {
            let epoch = parse_rfc3339_utc(retained).unwrap();
            CopyProbeObs {
                active: epoch > eval_epoch,
                retained_until: retained.to_owned(),
                retained_until_epoch: epoch,
                administrative_domain: domain.to_owned(),
                contradicted: false,
                corroborated_identity: id,
            }
        };

        // 1. Two active copies across two domains on DISTINCT volumes -> INDEPENDENT_CORROBORATED -> VERIFIED_EXACT
        let distinct_copies = vec![
            make_copy("domain-a", "2027-06-01T00:00:00Z", Some((0x1111, 10))),
            make_copy("domain-b", "2027-12-01T00:00:00Z", Some((0x2222, 20))),
        ];
        let summary = summarize_external_ref_assurance(
            Availability::ProbedPresent,
            true,
            false,
            &distinct_copies,
        );
        assert_eq!(summary.assurance, Assurance::IndependentCorroborated);
        assert_eq!(summary.copies_active, 2);
        assert_eq!(summary.copies_active_domains, 2);
        assert_eq!(summary.copies_corroborated, 2);
        assert_eq!(summary.copies_corroborated_storage_identities, 2);
        assert_eq!(
            summary.earliest_retained_until.as_deref(),
            Some("2027-06-01T00:00:00Z")
        );

        let ext_report = ExternalRefReport {
            id: "ext1".to_owned(),
            locator: "../ext/primary.bin".to_owned(),
            role: "dataset".to_owned(),
            required: true,
            reason: ReasonCode::Ok,
            hash_alg: Some(HashAlg::Sha256),
            expected_digest: Some("a".repeat(64)),
            expected_bytes: Some(128),
            probe_receipt_sha256: Some("b".repeat(64)),
            primary_availability: Some(Availability::ProbedPresent),
            assurance: Some(summary.assurance),
            receipt_observed_at: Some("2026-12-10T00:00:00Z".to_owned()),
            evaluated_at: Some("2026-12-10T00:00:00Z".to_owned()),
            expiry_basis: Some(ExpiryBasis::AsOfArgument),
            copies_total: Some(2),
            copies_active: Some(summary.copies_active),
            copies_active_domains: Some(summary.copies_active_domains),
            copies_corroborated: Some(summary.copies_corroborated),
            copies_corroborated_storage_identities: Some(
                summary.copies_corroborated_storage_identities,
            ),
            earliest_retained_until: summary.earliest_retained_until.clone(),
        };
        let pres = evaluate_preservation(std::slice::from_ref(&ext_report), true);
        assert_eq!(pres.status, PreservationStatus::VerifiedExact);
        assert_eq!(
            compute_disposition(CompletenessStatus::Complete, pres.status),
            Disposition::PreservedComplete
        );
        assert_eq!(default_retirement().status, RetirementStatus::NotEvaluated);

        // 2. Same two domains on SAME volume serial -> CORROBORATED (1 storage identity) -> PARTIALLY_PRESERVED
        let same_vol_copies = vec![
            make_copy("domain-a", "2027-06-01T00:00:00Z", Some((0x1111, 10))),
            make_copy("domain-b", "2027-12-01T00:00:00Z", Some((0x1111, 20))),
        ];
        let same_vol = summarize_external_ref_assurance(
            Availability::ProbedPresent,
            true,
            false,
            &same_vol_copies,
        );
        assert_eq!(same_vol.assurance, Assurance::Corroborated);
        assert_eq!(same_vol.copies_corroborated, 2);
        assert_eq!(same_vol.copies_corroborated_storage_identities, 1);

        let mut partial_report = ext_report.clone();
        partial_report.assurance = Some(same_vol.assurance);
        let partial_pres = evaluate_preservation(&[partial_report], true);
        assert_eq!(partial_pres.status, PreservationStatus::PartiallyPreserved);
        assert_eq!(
            compute_disposition(CompletenessStatus::Complete, partial_pres.status),
            Disposition::CompleteUnpreserved
        );

        // 3. Two distinct volumes in only ONE active domain -> INSUFFICIENT -> NOT_EVALUATED
        let one_domain_copies = vec![
            make_copy("domain-a", "2027-06-01T00:00:00Z", Some((0x1111, 10))),
            make_copy("domain-a", "2027-12-01T00:00:00Z", Some((0x2222, 20))),
        ];
        let one_dom = summarize_external_ref_assurance(
            Availability::ProbedPresent,
            true,
            false,
            &one_domain_copies,
        );
        assert_eq!(one_dom.copies_active_domains, 1);
        assert_eq!(one_dom.assurance, Assurance::Insufficient);

        // 4. Expired local copy never counts toward corroboration
        let expired_local_copies = vec![
            make_copy("domain-a", "2026-01-01T00:00:00Z", Some((0x1111, 10))),
            make_copy("domain-b", "2027-06-01T00:00:00Z", None),
            make_copy("domain-c", "2027-12-01T00:00:00Z", None),
        ];
        let exp_local = summarize_external_ref_assurance(
            Availability::ProbedPresent,
            true,
            false,
            &expired_local_copies,
        );
        assert_eq!(exp_local.copies_active, 2);
        assert_eq!(exp_local.copies_active_domains, 2);
        assert_eq!(exp_local.copies_corroborated, 0);
        assert_eq!(exp_local.assurance, Assurance::Attested);
    }

    #[test]
    fn external_ref_report_new_fields_have_zero_boolean_values() {
        let rep = ExternalRefReport {
            id: "ext1".to_owned(),
            locator: "../ext/primary.bin".to_owned(),
            role: "dataset".to_owned(),
            required: true,
            reason: ReasonCode::Ok,
            hash_alg: Some(HashAlg::Sha256),
            expected_digest: Some("a".repeat(64)),
            expected_bytes: Some(256),
            probe_receipt_sha256: Some("b".repeat(64)),
            primary_availability: Some(Availability::ProbedPresent),
            assurance: Some(Assurance::IndependentCorroborated),
            receipt_observed_at: Some("2026-12-10T00:00:00Z".to_owned()),
            evaluated_at: Some("2026-12-10T12:00:00Z".to_owned()),
            expiry_basis: Some(ExpiryBasis::AsOfArgument),
            copies_total: Some(2),
            copies_active: Some(2),
            copies_active_domains: Some(2),
            copies_corroborated: Some(2),
            copies_corroborated_storage_identities: Some(2),
            earliest_retained_until: Some("2027-06-01T00:00:00Z".to_owned()),
        };
        let value = serde_json::to_value(&rep).unwrap();
        let mut bool_keys = Vec::new();
        collect_bool_keys(&value, "", &mut bool_keys);
        assert_eq!(
            bool_keys,
            vec!["required".to_owned()],
            "new ExternalRefReport fields must not introduce booleans: {bool_keys:?}"
        );
    }

    #[test]
    fn locator_classifier_and_collision_normalizer_enforce_copy_rules() {
        assert_eq!(classify_locator("s3://bucket/obj"), LocatorKind::NonLocal);
        assert_eq!(
            classify_locator("https://archive.invalid/a"),
            LocatorKind::NonLocal
        );
        assert_eq!(
            classify_locator(r"\\server\share\copy.bin"),
            LocatorKind::NonLocal
        );
        assert_eq!(
            classify_locator("//server/share/copy.bin"),
            LocatorKind::NonLocal
        );
        assert!(is_valid_copy_locator("s3://bucket/obj"));
        assert!(!is_valid_copy_locator("relative/copy.bin"));
        assert!(!is_valid_copy_locator("../copy.bin"));

        #[cfg(windows)]
        {
            assert_eq!(
                classify_locator("D:/backup/c1.bin"),
                LocatorKind::LocalAbsolute
            );
            assert_eq!(
                classify_locator(r"\\?\D:\backup\c1.bin"),
                LocatorKind::LocalAbsolute
            );
            assert_eq!(
                classify_locator("D:relative/c1.bin"),
                LocatorKind::LocalAmbiguous
            );
            assert_eq!(
                classify_locator("/drive-relative/c1.bin"),
                LocatorKind::LocalAmbiguous
            );
            assert!(is_valid_copy_locator("D:/backup/c1.bin"));
            assert!(!is_valid_copy_locator("D:relative/c1.bin"));
            assert!(!is_valid_copy_locator("/drive-relative/c1.bin"));
            assert!(!is_valid_copy_locator("D:/backup/../c1.bin"));
            assert!(!is_valid_copy_locator("D:/backup/c1.bin:ads"));
        }

        let norm_a = normalize_locator_for_collision("D:/backup/c1.bin");
        let norm_b = normalize_locator_for_collision(r"d:\backup\C1.BIN");
        let norm_c = normalize_locator_for_collision(r"\\?\D:\backup\c1.bin");
        assert!(check_member_name_collisions([norm_a.as_str(), norm_b.as_str()]).is_err());
        assert!(check_member_name_collisions([norm_a.as_str(), norm_c.as_str()]).is_err());
    }

    #[test]
    fn hash_reader_bounded_stops_at_limit_without_reading_past_cap() {
        struct CountingReader {
            remaining: usize,
            reads_bytes: usize,
        }
        impl io::Read for CountingReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = buf.len().min(self.remaining);
                for byte in &mut buf[..n] {
                    *byte = b'x';
                }
                self.remaining -= n;
                self.reads_bytes += n;
                Ok(n)
            }
        }

        // Exact limit succeeds and returns expected SHA-256
        let ok_bytes = vec![b'x'; 128];
        let (digest, total) = hash_reader_bounded(ok_bytes.as_slice(), 128).unwrap();
        assert_eq!(total, 128);
        assert_eq!(digest, files::hash(&ok_bytes));

        // Over-limit reader fails without reading past limit + 1
        let mut reader = CountingReader {
            remaining: 10 * 1024 * 1024,
            reads_bytes: 0,
        };
        let err = hash_reader_bounded(&mut reader, 100).unwrap_err();
        assert!(err.to_string().contains("exceeds size limit"), "{err}");
        assert!(
            reader.reads_bytes <= 101,
            "reader consumed {} bytes past 100-byte limit",
            reader.reads_bytes
        );
    }

    #[test]
    fn copy_probe_boundary_distinguishes_missing_unreachable_and_not_probed() {
        let digest = files::hash(b"payload");
        assert_eq!(
            classify_copy_probe(&RawProbeOutcome::Missing, &digest, 7, Some(7)),
            Availability::ProbedMissing
        );
        assert_eq!(
            classify_copy_probe(&RawProbeOutcome::Unreachable, &digest, 7, Some(7)),
            Availability::ProbedUnreachable
        );
        assert_eq!(
            classify_copy_probe(&RawProbeOutcome::NotLocal, &digest, 7, Some(7)),
            Availability::NotProbed
        );
        let read_ok = RawProbeOutcome::Read {
            digest: digest.clone(),
            logical_bytes: 7,
            identity: (1, 2),
            final_path: PathBuf::from("/tmp/copy.bin"),
        };
        assert_eq!(
            classify_copy_probe(&read_ok, &digest, 7, Some(7)),
            Availability::ProbedPresent
        );
        assert_eq!(
            classify_copy_probe(&read_ok, &"0".repeat(64), 7, Some(7)),
            Availability::ProbedDigestMismatch
        );
        assert_eq!(
            classify_copy_probe(&read_ok, &digest, 99, Some(7)),
            Availability::ProbedSizeMismatch
        );

        // Live probe of a nonexistent absolute path classifies strictly as Missing
        let missing_path = std::env::temp_dir().join(format!(
            "wed-a09-nonexistent-copy-{}.bin",
            std::process::id()
        ));
        let raw = probe_local_file(None, missing_path.to_str().unwrap());
        assert!(matches!(raw, RawProbeOutcome::Missing));
        assert_eq!(
            classify_copy_probe(&raw, &digest, 7, Some(7)),
            Availability::ProbedMissing
        );

        // Live probe of a remote URI classifies strictly as NotLocal -> NotProbed
        let raw_uri = probe_local_file(None, "s3://bucket/missing-copy.bin");
        assert!(matches!(raw_uri, RawProbeOutcome::NotLocal));
        assert_eq!(
            classify_copy_probe(&raw_uri, &digest, 7, Some(7)),
            Availability::NotProbed
        );

        // Locator privacy redacts absolute/sensitive paths while preserving safe relative paths
        assert_eq!(
            report_external_locator("../ext/primary.bin"),
            "../ext/primary.bin"
        );
        assert_eq!(
            report_external_locator(r"C:\vault\primary.bin"),
            REDACTED_EXTERNAL_LOCATOR
        );
        assert_eq!(
            report_external_locator("/home/alice/vault/primary.bin"),
            REDACTED_EXTERNAL_LOCATOR
        );
        assert_eq!(
            report_external_locator(r"\\localhost\vault\primary.bin"),
            REDACTED_EXTERNAL_LOCATOR
        );
        assert_eq!(
            report_external_locator("../secrets/primary.bin"),
            REDACTED_EXTERNAL_LOCATOR
        );
    }

    #[test]
    fn lexical_redaction_matcher_operates_without_filesystem_access_and_redacts_members() {
        // Synthetic paths that do not exist on any mounted filesystem: lexical matching must
        // resolve workspace-relative paths purely from syntax without issuing metadata/open calls.
        #[cfg(windows)]
        {
            let root_final = r"\\?\Q:\nonexistent-mount\ws";
            let root = Path::new(root_final);
            assert_eq!(
                workspace_relative_if_inside_lexical(
                    "q:/nonexistent-mount/ws/sub/copy.bin",
                    None,
                    root,
                    root_final
                )
                .as_deref(),
                Some("sub/copy.bin")
            );
            assert_eq!(
                workspace_relative_if_inside_lexical(
                    r"\\?\Q:\nonexistent-mount\ws\receipt.json",
                    None,
                    root,
                    root_final
                )
                .as_deref(),
                Some("receipt.json")
            );
            assert!(
                workspace_relative_if_inside_lexical(
                    "Q:/nonexistent-mount/ws_sibling/copy.bin",
                    None,
                    root,
                    root_final
                )
                .is_none()
            );
            assert!(
                workspace_relative_if_inside_lexical(
                    "s3://bucket/nonexistent-mount/ws/copy.bin",
                    None,
                    root,
                    root_final
                )
                .is_none()
            );
        }
        #[cfg(not(windows))]
        {
            let root_final = "/nonexistent-mount/ws";
            let root = Path::new(root_final);
            assert_eq!(
                workspace_relative_if_inside_lexical(
                    "/nonexistent-mount/ws/sub/copy.bin",
                    None,
                    root,
                    root_final
                )
                .as_deref(),
                Some("sub/copy.bin")
            );
            assert!(
                workspace_relative_if_inside_lexical(
                    "/nonexistent-mount/ws_sibling/copy.bin",
                    None,
                    root,
                    root_final
                )
                .is_none()
            );
        }

        // Declared member row paths (including nested sidecar/ingestion paths) are redacted.
        let mut member = MemberReport {
            path: "sub/copy.bin".to_owned(),
            role: "artifact".to_owned(),
            required: true,
            status: MemberStatus::Verified,
            reason: ReasonCode::Ok,
            hash_alg: HashAlg::Sha256,
            expected_sha256: "a".repeat(64),
            observed_sha256: Some("a".repeat(64)),
            expected_bytes: Some(12),
            observed_bytes: Some(12),
            filter: Some("candidate".to_owned()),
            file_identity: None,
            sidecar: Some(SidecarReport {
                target_path: "sub/copy.bin".to_owned(),
                hash_alg: HashAlg::Sha256,
                expected_digest: "a".repeat(64),
                observed_digest: Some("a".repeat(64)),
                producer: "docling".to_owned(),
                schema: SIDECAR_SCHEMA.to_owned(),
                binding_status: SidecarBindingStatus::SourceHashBound,
                association_only: true,
                ingestion: Some(SidecarIngestionReport {
                    status: SidecarIngestStatus::IngestedFull,
                    authority: SidecarAuthority::AssociationOnlySourceIsTruth,
                    source_of_truth_path: "sub/copy.bin".to_owned(),
                    observed_source_sha256: Some("a".repeat(64)),
                    declared_source_path: Some("sub/copy.bin".to_owned()),
                    declared_source_sha256: Some("a".repeat(64)),
                    document_schema: Some(SIDECAR_SCHEMA.to_owned()),
                    extractor: None,
                    content: Some(SidecarContentReport {
                        kind: SidecarContentKind::DocumentParse,
                        path: Some("sub/copy.bin".to_owned()),
                        hash_alg: Some(HashAlg::Sha256),
                        expected_sha256: Some("a".repeat(64)),
                        observed_sha256: Some("a".repeat(64)),
                        expected_bytes: Some(12),
                        observed_bytes: Some(12),
                        media_type: None,
                        verification_status: ContentVerificationStatus::VerifiedMember,
                    }),
                    coverage: None,
                    metadata: None,
                }),
            }),
        };
        let member_redacted = RedactedPathIndex::build(vec!["sub/copy.bin".to_owned()], false);
        redact_member_report_paths(&mut member, &member_redacted);
        assert_eq!(member.path, REDACTED_EXTERNAL_LOCATOR);
        let sc = member.sidecar.as_ref().unwrap();
        assert_eq!(sc.target_path, REDACTED_EXTERNAL_LOCATOR);
        let ing = sc.ingestion.as_ref().unwrap();
        assert_eq!(ing.source_of_truth_path, REDACTED_EXTERNAL_LOCATOR);
        assert_eq!(
            ing.declared_source_path.as_deref(),
            Some(REDACTED_EXTERNAL_LOCATOR)
        );
        assert_eq!(
            ing.content.as_ref().and_then(|c| c.path.as_deref()),
            Some(REDACTED_EXTERNAL_LOCATOR)
        );
    }

    #[test]
    fn redaction_extracts_from_rejected_receipts_classifies_abs_paths_and_normalizes_aliases() {
        // 1. Streaming visitor preserves duplicate keys (copies and locator) and collects beyond
        //    any small fixed entry cap; malformed/trailing JSON returns Incomplete so callers
        //    suppress path-bearing output fail-closed.
        let dup_copies = concat!(
            r#"{"schema":"wrong","copies":[{"locator":"C:/lab/ws/earlier-dup.bin","#,
            r#""locator":"C:/lab/ws/second-loc.bin"}],"copies":[{"locator":"s3://b/c"}]}"#,
        );
        assert_eq!(
            extract_receipt_copy_locators_for_redaction(dup_copies.as_bytes()),
            ReceiptRedactionScan::Complete(vec![
                "C:/lab/ws/earlier-dup.bin".to_owned(),
                "C:/lab/ws/second-loc.bin".to_owned(),
                "s3://b/c".to_owned(),
            ])
        );

        let mut many_copies = String::from(r#"{"copies":["#);
        for i in 1..=35 {
            if i > 1 {
                many_copies.push(',');
            }
            many_copies.push_str(&format!(r#"{{"locator":"C:/lab/ws/copy-{i}.bin"}}"#));
        }
        many_copies.push_str("]}");
        let ReceiptRedactionScan::Complete(many_out) =
            extract_receipt_copy_locators_for_redaction(many_copies.as_bytes())
        else {
            panic!("expected Complete scan for 35 copies");
        };
        assert_eq!(many_out.len(), 35);
        assert_eq!(many_out[32], "C:/lab/ws/copy-33.bin");

        assert_eq!(
            extract_receipt_copy_locators_for_redaction(b"{not-json"),
            ReceiptRedactionScan::Incomplete
        );
        assert_eq!(
            extract_receipt_copy_locators_for_redaction(
                br#"{"copies":[{"locator":"C:/lab/ws/a.bin"}]} trailing"#
            ),
            ReceiptRedactionScan::Incomplete
        );

        // 2. Path-semantic absolute classification catches forms the privacy regex misses
        for abs in [
            "C:/-vault/data.bin",
            r"C:\-vault\data.bin",
            "C:rel-on-drive.bin",
            r"\\?\C:\-vault\data.bin",
            r"\\server\share\-vault.bin",
            "//server/share/-vault.bin",
            "/-vault/data.bin",
            r"\-vault\data.bin",
            "../secrets/token.bin",
        ] {
            assert_eq!(
                report_external_locator(abs),
                REDACTED_EXTERNAL_LOCATOR,
                "expected REDACTED for {abs}"
            );
        }
        for rel in [
            "../ext/primary.bin",
            "sub/data-01.bin",
            "./normal.bin",
            "s3://archive-bucket/object.bin",
        ] {
            assert_eq!(report_external_locator(rel), rel);
        }

        // 3. Relative-locator normalization matches aliases on both sides
        assert_eq!(
            normalize_relative_ws_path("./copy.bin").as_deref(),
            Some("copy.bin")
        );
        assert_eq!(
            normalize_relative_ws_path(r".\copy.bin").as_deref(),
            Some("copy.bin")
        );
        assert_eq!(
            normalize_relative_ws_path("sub/../copy.bin").as_deref(),
            Some("copy.bin")
        );
        assert_eq!(
            normalize_relative_ws_path("sub/./dir/../copy.bin").as_deref(),
            Some("sub/copy.bin")
        );
        assert!(normalize_relative_ws_path("../escape.bin").is_none());

        let idx_plain = RedactedPathIndex::build(vec!["copy.bin".to_owned()], false);
        let idx_dot = RedactedPathIndex::build(vec!["./copy.bin".to_owned()], false);
        assert!(idx_plain.contains("./copy.bin"));
        assert!(idx_dot.contains("copy.bin"));
        assert!(idx_plain.contains("sub/../copy.bin"));
        assert!(!idx_plain.contains("other.bin"));

        #[cfg(windows)]
        {
            let root_final = r"\\?\Q:\nonexistent-mount\ws";
            let root = Path::new(root_final);
            let base = ws_lexical_base(root, root_final);
            for alias in [
                "./copy.bin",
                r".\copy.bin",
                "sub/../copy.bin",
                "../ws/copy.bin",
            ] {
                assert_eq!(
                    workspace_relative_if_inside_lexical(alias, Some(base), root, root_final)
                        .as_deref(),
                    Some("copy.bin"),
                    "alias={alias}"
                );
            }
            assert!(
                workspace_relative_if_inside_lexical(
                    "../ext/primary.bin",
                    Some(base),
                    root,
                    root_final
                )
                .is_none()
            );
        }
        #[cfg(not(windows))]
        {
            let root_final = "/nonexistent-mount/ws";
            let root = Path::new(root_final);
            let base = ws_lexical_base(root, root_final);
            for alias in ["./copy.bin", "sub/../copy.bin", "../ws/copy.bin"] {
                assert_eq!(
                    workspace_relative_if_inside_lexical(alias, Some(base), root, root_final)
                        .as_deref(),
                    Some("copy.bin"),
                    "alias={alias}"
                );
            }
            assert!(
                workspace_relative_if_inside_lexical(
                    "../ext/primary.bin",
                    Some(base),
                    root,
                    root_final
                )
                .is_none()
            );
        }
    }

    #[test]
    fn redaction_index_deduplicates_and_avoids_quadratic_matching() {
        // 1. Receipt near MAX_RECEIPT_BYTES repeating one workspace path 20,000 times (plus
        //    lexical/case aliases) collapses to a single indexed entry and performs 1 comparison
        //    per inventory row against 100,000 unrelated rows (not 2,000,000,000).
        let mut repeated = String::from(r#"{"copies":["#);
        for i in 0..20_000usize {
            if i > 0 {
                repeated.push(',');
            }
            let entry = match i {
                1 => r#""./copy.bin""#,
                2 => r#""sub/../copy.bin""#,
                #[cfg(windows)]
                3 => r#""COPY.BIN""#,
                _ => r#""copy.bin""#,
            };
            repeated.push_str(entry);
        }
        repeated.push_str("]}");
        assert!(
            (repeated.len() as u64) <= MAX_RECEIPT_BYTES,
            "fixture must stay within MAX_RECEIPT_BYTES"
        );
        let ReceiptRedactionScan::Complete(extracted) =
            extract_receipt_copy_locators_for_redaction(repeated.as_bytes())
        else {
            panic!("expected Complete scan for repeated-path receipt");
        };
        assert_eq!(extracted.len(), 20_000);

        let idx = RedactedPathIndex::build(extracted, false);
        assert_eq!(idx.len(), 1);
        assert!(idx.contains("copy.bin"));
        assert!(idx.contains("./copy.bin"));
        assert!(idx.contains("sub/../copy.bin"));
        #[cfg(windows)]
        assert!(idx.contains("Copy.Bin"));

        let mut total_comparisons = 0usize;
        for i in 0..100_000usize {
            let p = format!("inv/file-{i}.bin");
            let (matched, cmps) = idx.contains_counted(&p);
            assert!(!matched);
            total_comparisons += cmps;
        }
        assert_eq!(total_comparisons, 100_000);

        // 2. Many distinct normalized paths (8,000) against 10,000 unrelated rows stay logarithmic
        //    (binary search on Windows) or O(1) (HashSet on non-Windows).
        let many_idx =
            RedactedPathIndex::build((0..8_000usize).map(|i| format!("sub/copy-{i}.bin")), false);
        assert_eq!(many_idx.len(), 8_000);
        assert!(many_idx.contains("sub/copy-0.bin"));
        assert!(many_idx.contains("./sub/copy-4242.bin"));
        assert!(many_idx.contains("sub/copy-7999.bin"));
        #[cfg(windows)]
        assert!(many_idx.contains("SUB/COPY-4242.BIN"));

        let mut many_comparisons = 0usize;
        for i in 0..10_000usize {
            let p = format!("other/item-{i}.bin");
            let (matched, cmps) = many_idx.contains_counted(&p);
            assert!(!matched);
            many_comparisons += cmps;
        }
        assert!(
            many_comparisons <= 10_000 * 15,
            "expected logarithmic/O(1) lookups, got {many_comparisons}"
        );

        // 3. Fail-safe suppression remains O(1) and matches every path.
        let suppressed = RedactedPathIndex::build(Vec::<String>::new(), true);
        assert!(suppressed.is_active());
        assert_eq!(suppressed.contains_counted("report.json"), (true, 0));
    }
}
