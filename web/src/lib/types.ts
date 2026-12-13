// API data types (mirroring the Go JSON structures).

export type Role = "administrator" | "operator" | "viewer";
export type Theme = "dark" | "light" | "system";
export type Language = "de" | "en";

export interface User {
  id: string;
  username: string;
  display_name: string;
  role: Role;
  enabled: boolean;
  theme: Theme;
  language: "" | Language;
  must_change_password: boolean;
  created_at: string;
  updated_at: string;
  last_login_at: string | null;
  passkey_count: number;
  /** Signs in through the identity provider; name and role come from there. */
  sso: boolean;
  email: string;
  emergency: boolean;
  orphaned_since?: string | null;
  orphan_reason?: "deleted" | "no_mapping" | "";
}

export interface SessionView {
  authenticated: boolean;
  initialized: boolean;
  application_name: string;
  default_language: Language;
  passkeys_available: boolean;
  user?: User;
  csrf_token?: string;
  step_up_valid?: boolean;
  must_change_password?: boolean;
  sso?: { label: string; auto_redirect: boolean };
  version?: string;
  mail_alerts?: string[];
}

export type SsoRuleType = "group" | "role" | "realm_role" | "app_role";
export type SsoProvider = "keycloak" | "entra" | "generic";

export interface SsoRule {
  type: SsoRuleType;
  value: string;
  id?: string;
  label?: string;
  subgroups?: boolean;
  role: Role;
  orphaned?: boolean;
}

export interface SsoEntry {
  type: SsoRuleType;
  value: string;
  id?: string;
  label?: string;
  source: "directory" | "seen" | "manual";
}

export interface SsoPaths {
  Base: string;
  Callback: string;
  Backchannel: string;
  Frontchannel: string;
  LoggedOut: string;
  LocalLogin: string;
}

export interface SsoSettings {
  enabled: boolean;
  status: "not_configured" | "inactive" | "active" | "active_error";
  provider: SsoProvider;
  display_name: string;
  keycloak_server: string;
  keycloak_realm: string;
  entra_tenant: string;
  issuer: string;
  client_id: string;
  has_client_secret: boolean;
  client_secret_env: boolean;
  client_secret?: string;
  clear_client_secret?: boolean;
  client_secret_expires: string;
  auto_redirect: boolean;
  provider_logout: boolean;
  auto_create: boolean;
  link_by_email: boolean;
  orphan_auto_delete: boolean;
  orphan_delete_days: number;
  directory: boolean;
  directory_sync: boolean;
  directory_sync_minutes: number;
  scopes: string;
  claim_groups: string;
  claim_username: string;
  claim_name: string;
  claim_email: string;
  clock_skew_seconds: number;
  max_session_hours: number;
  legacy_paths: boolean;
  checked: boolean;
  checked_at: string;
  check_error: string;
  activation_ready: boolean;
  client_auth: boolean;
  login_tested: boolean;
  rules: SsoRule[];
  keycloak: boolean;
  paths?: SsoPaths;
  legacy?: SsoPaths;
}

export interface SsoCheckItem {
  key: "discovery" | "client_auth" | "directory";
  ok: boolean;
  detail?: string;
  count?: number;
}

export interface SsoCheck {
  ok: boolean;
  client_auth: boolean;
  items: SsoCheckItem[];
}

export interface SsoTestResult {
  at: string;
  ok: boolean;
  error?: string;
  claims?: Record<string, unknown>;
  subject?: string;
  groups: string[];
  roles: string[];
  realm_roles: string[];
  matched: SsoRule[];
  role: string;
  account?: { action: "linked" | "email" | "create" | "denied" | "ambiguous"; username?: string; display_name?: string };
}

export interface RepositoryInfo {
  path: string;
  filesystem: string;
  mount_point: string;
  total_bytes: number;
  free_bytes: number;
  used_bytes: number;
  free_percent: number;
  writable: boolean;
  level: "ok" | "warning" | "critical" | "error";
  message?: string;
  format_version: number;
  network_storage: boolean;
}

export interface SetupStatus {
  initialized: boolean;
  application_name: string;
  external_url_locked?: boolean;
  external_url?: string;
  suggested_external_url?: string;
  default_timezone?: string;
  password_min_length?: number;
  repository?: RepositoryInfo;
  encryption?: { master_key_loaded: boolean; master_key_id: string };
}

export interface HostKey {
  type: string;
  fingerprint: string;
}

export type ServerStatus = "unknown" | "healthy" | "warning" | "error";

export interface PrivilegedInfo {
  server_id: string;
  method: "sudo" | "su" | "root";
  username: string;
  same_user: boolean;
  started_at: string;
  last_used_at: string;
  expires_at: string;
  absolute_expires_at: string;
}

export interface Server {
  id: string;
  name: string;
  description: string;
  host: string;
  ssh_port: number;
  username: string;
  auth_type: "password" | "ssh_key";
  has_password: boolean;
  has_private_key: boolean;
  has_key_passphrase: boolean;
  host_key_type: string;
  host_key_fingerprint: string;
  host_key_trusted_at: string | null;
  host_key_trusted_by: string;
  setup_state: "new" | "connected" | "ready";
  status: ServerStatus;
  status_code: string;
  status_message: string;
  helper_version: string;
  helper_status: HelperStatus;
  docker_detected: boolean | null;
  docker_version: string;
  os_name: string;
  os_version: string;
  architecture: string;
  kernel: string;
  systemd_detected: boolean | null;
  sudo_detected: boolean | null;
  clock_drift_seconds: number | null;
  created_at: string;
  updated_at: string;
  last_seen_at: string | null;
  last_health_check_at: string | null;
  privileged_session: PrivilegedInfo | null;
  /** Helper action or restore running on the server. */
  operation?: { kind: "install" | "update" | "repair" | "remove" | "restore" | "check"; started_at?: string };
}

export interface ConnectionResult {
  result: string;
  message: string;
  host_key?: HostKey;
  known_host_key?: HostKey;
  server: Server;
}

export interface Check {
  id: string;
  status: "ok" | "warning" | "error";
  detail?: string;
}

export interface AuditEntry {
  id: string;
  created_at: string;
  user_id?: string;
  username: string;
  source_ip: string;
  action: string;
  category: string;
  entity_type: string;
  entity_id: string;
  result: "success" | "failure";
  metadata: Record<string, unknown>;
}

export interface Passkey {
  id: string;
  name: string;
  created_at: string;
  last_used_at: string | null;
}

export interface Settings {
  general: {
    application_name: string;
    external_url: string;
    default_timezone: string;
    default_language: Language;
    default_retention: number;
    default_compression: string;
    default_hashing: string;
    default_bandwidth_mbps: number;
    max_jobs_per_server: number;
    max_jobs_global: number;
    docker_profile_root: string;
  };
  authentication?: {
    password_min_length: number;
    session_idle_hours: number;
    session_absolute_days: number;
    step_up_minutes: number;
    step_up_for_restore: boolean;
    login_max_failures: number;
    login_window_minutes: number;
  };
  security?: { trusted_proxies: string[]; outbound_allow: string[]; privileged_idle_minutes: number; privileged_absolute_minutes: number };
  storage?: {
    warning_free_percent: number;
    critical_free_percent: number;
    verify_interval_days: number;
    verify_all_periodic: boolean;
    restore_test_days: number;
    repository_encryption_default: boolean;
  };
  retention?: RetentionSettings;
  notifications?: NotificationSettings;
  report_mail?: ReportMailSettings;
  mail?: MailSettings;
  sso?: SsoSettings;
  system?: { initialized: boolean; recovery_confirmed: boolean; recovery_confirmed_at?: string };
  locked: string[] | null;
}

export type HelperStatus = "not_installed" | "current" | "update_available" | "unsupported" | "broken";

export interface HelperInfo {
  installed_version: string;
  expected_version: string;
  protocol: number;
  min_protocol: number;
  status: HelperStatus;
  install_path: string;
  config_path: string;
  state_path: string;
  sudoers_path: string;
  binary_available: boolean;
  architecture?: string;
  last_health_check: string | null;
}

export interface HelperResult {
  steps: Check[];
  server: Server;
}

export interface JobSchedule {
  type: "manual" | "daily" | "weekly" | "monthly" | "custom";
  cron?: string;
  time?: string;
  weekdays?: number[];
  day_of_month?: number;
}

export interface JobSource {
  id?: string;
  type?: "filesystem";
  path: string;
  recursive: boolean;
  critical: boolean;
  follow_symlinks: boolean;
  one_filesystem: boolean;
  missing_policy: "fail" | "warn";
  excludes: string[];
  origin?: SourceOrigin;
  sensitive?: boolean;
  /** File or directory as seen when the source was picked. */
  entry?: "file" | "dir";
}

export interface SourceOrigin {
  kind: "docker";
  role: "compose_file" | "env_file" | "secret" | "config" | "profile" | "volume" | "bind" | "build" | "dockerfile";
  project?: string;
  service?: string;
  container?: string;
  volume?: string;
  target?: string;
}

export interface StackRule {
  project: string; // "" = standalone containers
  mode: "live" | "stop_compose" | "stop_containers";
  containers?: string[];
}

export interface Consistency {
  mode: "live" | "hook" | "stop_containers" | "stop_compose" | "stacks";
  containers?: string[];
  project?: string;
  stacks?: StackRule[];
  pre_command?: string;
  post_command?: string;
  hook_timeout_sec?: number;
  sensitive?: boolean;
}

export interface DockerMount { type: string; name?: string; source: string; destination: string; driver?: string; rw: boolean }
export interface DockerContainer {
  id: string; name: string; image: string; image_id: string; state: string; project?: string; service?: string;
  working_dir?: string; config_files?: string[]; restart_policy?: string; mounts: DockerMount[];
}
export interface DockerVolume { name: string; driver: string; mountpoint: string; anonymous: boolean; used_by: string[] }
export interface ComposeInfo {
  project: string; working_dir: string; config_files: string[]; env_files: string[]; secrets: string[]; configs: string[];
  build_contexts: { service: string; context: string; dockerfile?: string }[]; profile_paths: { role: string; path: string }[]; error?: string;
}
export interface DockerScan {
  available: boolean; version: string; error?: string; containers: DockerContainer[]; volumes: DockerVolume[];
  projects: ComposeInfo[]; warnings: string[]; scanned_at: string;
}
export interface DockerState {
  scan: DockerScan | null;
  scanned_at?: string;
  stale?: boolean;
  hints?: Record<string, string[]>;
}
export interface DriftItem { code: string; detail: string; path?: string; info?: boolean }

/** Compose project backed up completely, following changes. */
export interface FollowStack { project: string; exclude_services?: string[]; skip_caches?: boolean }

export interface RunSummary {
  id: string;
  status: string;
  started_at: string | null;
  finished_at: string | null;
  warning_count?: number;
  trigger?: string;
}

export interface Job {
  id: string;
  server_id: string;
  server_name: string;
  name: string;
  description: string;
  enabled: boolean;
  remote_plan_hash: string;
  plan_revision: number;
  remote_state: "pending" | "installed" | "removed";
  schedule: JobSchedule;
  timezone: string;
  retention: number;
  hashing: "balanced" | "strict";
  compression: "fast" | "balanced" | "maximum";
  bandwidth_bps: number;
  next_run_at: string | null;
  health: "unknown" | "healthy" | "warning" | "error";
  health_reason: string;
  sla_hours: number;
  consistency: Consistency;
  artifacts: Artifact[];
  priority: "normal" | "low";
  docker_drift?: DriftItem[];
  missing_sources?: string[];
  encryption?: { enabled: boolean; converting: boolean };
  active_progress?: RunProgressInfo;
  effective_sla_hours?: number;
  change_rate?: number | null;
  sources: JobSource[];
  follow_stacks?: FollowStack[];
  created_at: string;
  updated_at: string;
  last_run: RunSummary | null;
  last_restore_point_at: string | null;
  last_test_restore_at?: string | null;
  restore_point_count: number;
  active_run_id?: string;
  repository_bytes?: number;
  latest_logical_bytes?: number;
  virtual_bytes?: number;
  stored_bytes?: number;
  missed_at?: string;
  source_entries?: Record<string, string>;
}

export interface JobWarning {
  code: string;
  message: string;
  path?: string;
  covered_by?: string;
}

export interface RunEvent {
  at: string;
  level: "info" | "warning" | "error";
  phase: string;
  code: string;
  params: Record<string, string | number> | null;
  message: string;
}

export interface Run {
  full_baseline?: string;
  warning_count: number;
  progress?: RunProgressInfo;
  id: string;
  job_id: string;
  job_name: string;
  server_id: string;
  server_name: string;
  trigger: "manual" | "scheduled" | "retry";
  requested_by: string;
  status: string;
  phase: string;
  transfer_type: string;
  logical_bytes: number;
  changed_bytes: number;
  transferred_bytes: number;
  file_count: number;
  changed_file_count: number;
  deleted_file_count: number;
  new_objects: number;
  new_object_bytes: number;
  restore_point_id: string;
  attempt: number;
  error_code: string;
  message: string;
  note: string;
  stats: Record<string, number> | null;
  started_at: string | null;
  finished_at: string | null;
  not_before: string | null;
  created_at: string;
  events?: RunEvent[];
}

export interface VerifyInfo {
  full: boolean;
  objects: number;
  bytes: number;
  problems: string[];
  seconds: number;
}

export interface RestorePointInfo {
  id: string;
  job_id: string;
  run_id: string;
  created_at: string;
  status: "available" | "corrupt" | "deleted";
  transfer_type: string;
  logical_bytes: number;
  physical_new_bytes: number;
  file_count: number;
  verification_status: "ingest_checked" | "queued" | "running" | "verified" | "failed" | "not_verified";
  verified_at: string | null;
  verification_detail: VerifyInfo | null;
  pinned: boolean;
  note: string;
  job_name: string;
  server_id: string;
  server_name: string;
  run_started_at: string | null;
  run_finished_at: string | null;
  transferred_bytes: number;
  /** Current role in the chain: the oldest point is the full backup. */
  backup_type: "full" | "incremental";
  /** Size the point physically occupies in the repository; null while measured. */
  stored_bytes: number | null;
  /** When the point was finished and committed to the repository. */
  completed_at: string;
}

export interface ManifestEntry {
  path: string;
  name: string;
  source_id: string;
  type: "file" | "dir" | "symlink";
  size: number;
  mtime_ns: number;
  mode: number;
  uid: number;
  gid: number;
  user: string;
  group: string;
  link?: string;
  hash?: string;
  /** Directories: size of all files below (tree view). */
  total_size?: number;
  /** Parent folder that was not backed up itself. */
  virtual?: boolean;
}

export interface ManifestListing {
  path: string;
  entries: ManifestEntry[];
  truncated: boolean;
}

export interface ChangeEntry {
  path: string;
  change: "added" | "changed" | "deleted" | "metadata";
  old_size: number;
  new_size: number;
  old_hash?: string;
  new_hash?: string;
  type: string;
}

export interface Comparison {
  from: RestorePointInfo;
  to: RestorePointInfo;
  counts: Record<ChangeEntry["change"], number>;
  changes: ChangeEntry[];
  truncated: boolean;
}

export interface RepositorySummary {
  repository: RepositoryInfo;
  logical_bytes: number;
  physical_bytes: number;
  saved_percent: number;
  restore_points: number;
  measured_at: string;
  jobs: { job_id: string; job_name: string; server_name: string; restore_points: number; logical_bytes: number; physical_bytes: number; newest: string | null }[];
  usage?: StorageUsage | null;
  measuring?: boolean;
}

export interface StorageUsage {
  backup_bytes: number;
  orphaned_bytes: number;
  exports_bytes: number;
  temp_bytes: number;
  app_bytes: number;
  own_bytes: number;
  other_bytes: number;
  same_fs_app_data: boolean;
  measured_at: string;
}

export interface RunProgressInfo {
  phase: string;
  done: number;
  total: number;
  percent: number;
  estimated: boolean;
  rate_bps: number;
  eta_seconds: number;
  phase_started_at: string;
  items_done?: number;
  items_total?: number;
  /** Step within the phase (ingest: objects, manifest, sync, verify). */
  step?: string;
  /** Where the scan currently is. */
  location?: { kind: "stack" | "container" | "volume" | "manual" | "command"; name: string; path: string };
}

export interface DirEntryInfo {
  name: string;
  path: string;
  type: "dir" | "file" | "symlink" | "symlink_dir" | "other";
  size: number;
  mode: number;
  user: string;
  group: string;
  mtime_ns: number;
  link?: string;
  system: boolean;
}

export interface DirListing {
  path: string;
  entries: DirEntryInfo[];
  total: number;
  truncated: boolean;
}

export const terminalRunStatus = ["completed", "failed", "canceled", "interrupted"];

export interface RestoreRequest {
  restore_point_id: string;
  scope: "job" | "sources" | "paths" | "stacks";
  paths: string[];
  stacks: string[];
  target_server_id: string;
  path_mode: "original" | "alternate";
  alternate_root: string;
  conflict: "overwrite" | "skip" | "rename";
  mirror: boolean;
  verify: "auto" | "full" | "sample" | "none";
  verify_before: boolean;
  safety_backup: boolean;
  stop_containers: boolean;
  start_compose: boolean;
  confirm: boolean;
}

export interface RestorePreview {
  files_create: number;
  files_overwrite: number;
  files_skip: number;
  files_rename: number;
  dirs_create: number;
  symlinks: number;
  total_bytes: number;
  mirror_deletes: number;
  unknown_uids: number[];
  unknown_gids: number[];
  target_free_bytes: number;
  staging_free_bytes: number;
  containers: string[];
  docker_available: boolean;
  warnings: string[];
}

export interface RestoreResult extends RestorePreview {
  written: number;
  skipped: number;
  renamed: number;
  hardlinks: number;
  deleted: number;
  failed: number;
  verified_files: number;
  verify_failures: number;
  cleaned: boolean;
  compose_started: string[];
  errors: string[];
}

export interface RestoreInfo {
  id: string;
  kind: "restore" | "test";
  restore_point_id: string;
  job_id: string;
  job_name: string;
  target_server_id: string;
  target_name: string;
  status: "queued" | "running" | "completed" | "failed" | "canceled";
  phase: string;
  options: { request: RestoreRequest; options: { alternate_root: string; conflict: string; mirror: boolean; verify: string } };
  result: Partial<RestoreResult>;
  error_code: string;
  message: string;
  safety_run_id: string;
  created_by: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  events?: RunEvent[];
}

export interface ExportInfo {
  id: string;
  restore_point_id: string;
  job_id: string;
  job_name: string;
  format: "tar.zst" | "tar.gz" | "zip";
  paths: string[];
  status: "running" | "ready" | "failed" | "expired";
  size_bytes: number;
  sha256: string;
  files: number;
  message: string;
  created_by: string;
  created_at: string;
  /** null: kept permanently */
  expires_at: string | null;
  restore_point_created_at: string;
}

/** Retention periods; 0 keeps permanently. */
export interface RetentionSettings {
  audit_days: number;
  run_history_days: number;
  report_days: number;
  restore_history_days: number;
  notification_days: number;
  deleted_point_days: number;
  directory_cache_days: number;
  application_log_days: number;
  mail_log_days: number;
  export_hours: number;
}

export interface RetentionRun {
  at: string;
  removed: Record<string, number>;
  errors: string[];
}

export interface NotificationSettings {
  enabled: boolean;
  recipients: string[];
  events: Record<string, boolean>;
  send_recovery: boolean;
  available_events: string[];
}

export type MailMode = "off" | "simulation" | "live";
export type MailTransport = "smtp" | "m365_app" | "ms_account";

export interface MailSettings {
  mode: MailMode;
  from_address: string;
  from_name: string;
  reply_to_enabled: boolean;
  reply_to: string;
  transport: MailTransport;
  smtp_host: string;
  smtp_port: number;
  smtp_encryption: "starttls" | "tls" | "none";
  smtp_auth: boolean;
  smtp_username: string;
  has_smtp_password: boolean;
  smtp_password_env: boolean;
  smtp_password_expires: string;
  smtp_password?: string;
  clear_smtp_password?: boolean;
  app_tenant: string;
  app_client_id: string;
  has_app_secret: boolean;
  app_secret_env: boolean;
  app_secret_expires: string;
  app_secret?: string;
  app_object_id: string;
  account_type: "organizations" | "consumers" | "common";
  account_client_id: string;
  has_account_secret: boolean;
  account_secret_env: boolean;
  account_secret_expires: string;
  account_secret?: string;
  account_route: "graph" | "smtp";
  account_smtp_host: string;
  account_address: string;
  account_connected: boolean;
  account_route_linked: string;
  account_expired: boolean;
  verified: boolean;
  checked_at: string;
  redirect_uri: string;
  log_retention_days: number;
}

export interface MailLogEntry {
  id: string;
  created_at: string;
  updated_at: string;
  kind: "message" | "test" | "check";
  trigger: string;
  username: string;
  from_address: string;
  from_name: string;
  to: string[];
  cc: string[];
  bcc: string[];
  reply_to: string;
  subject: string;
  message_id: string;
  transport: string;
  mode: string;
  status: "sent" | "simulated" | "not_sent" | "queued" | "failed";
  attempts: number;
  response: string;
  attachments: string[];
}

export interface NotificationEntry {
  id: string;
  event: string;
  entity_type: string;
  entity_id: string;
  title: string;
  state: "open" | "resolved";
  opened_at: string;
  last_sent_at: string | null;
  resolved_at: string | null;
  send_error: string;
}

export interface Artifact {
  artifact_id: string;
  name: string;
  /** "", "stack:<project>" or "container:<name>" (display only). */
  scope?: string;
  command: string;
  output_path: string;
  cleanup_command?: string;
  critical: boolean;
  timeout_sec: number;
  sensitive?: boolean;
}

export interface PreviewScanResult {
  files: number;
  dirs: number;
  symlinks: number;
  special: number;
  bytes: number;
  sources: { path: string; files: number; bytes: number; missing: boolean }[];
  mountpoints: string[];
  unreadable: string[];
  truncated: boolean;
  seconds: number;
}

/** Result of a synchronization with the directory. */
export interface SsoSyncResult {
  at: string;
  checked: number;
  orphaned: number;
  restored: number;
  updated: number;
  failed: number;
  renamed: boolean;
  directory: boolean;
  error?: string;
}

/** Orphaned account of the identity provider. */
export interface SsoOrphan {
  id: string;
  username: string;
  display_name: string;
  email: string;
  reason: "deleted" | "no_mapping";
  orphaned_since: string;
  last_login_at: string | null;
}

/** Person of the directory in the preview of "pre-create accounts". */
export interface SsoCandidate {
  subject: string;
  name: string;
  email: string;
  username: string;
  role: Role;
  status: "new" | "link" | "exists";
  user_id?: string;
}

/** Snapshot of a finished run with its own retention. */
export interface BackupReport {
  id: string;
  run_id: string;
  job_id: string;
  job_name: string;
  server_id: string;
  server_name: string;
  status: string;
  trigger: string;
  requested_by: string;
  started_at: string | null;
  finished_at: string;
  duration_seconds: number;
  transfer_type: string;
  logical_bytes: number;
  transferred_bytes: number;
  new_object_bytes: number;
  file_count: number;
  changed_file_count: number;
  warning_count: number;
  error_code: string;
  message: string;
  restore_point_id: string;
  created_at: string;
  data?: { run: Run | null; sources: { type: string; path: string; critical: boolean; origin?: string }[]; stacks: string[] };
}

/** Backup reports by e-mail. */
export interface ReportMailSettings {
  recipients: string[];
  per_run: "off" | "problems" | "all";
  summary: "off" | "daily" | "weekly";
  weekday: number;
  hour: number;
  jobs: string[];
}

/** Compose project contained in a restore point. */
export interface PointStack {
  project: string;
  working_dir: string;
  followed: boolean;
  compose_files: string[];
  parts: { role: string; path: string; volume?: string; service?: string }[];
}
