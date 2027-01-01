export type DataSourceStatus = 'available' | 'missing' | 'unavailable'

export interface OverviewResponse {
  simulations: {
    count: number
    completed: number
    attempted: number
    successful_sends: number
    failed_sends: number
  }
  network_events: { count: number | null; available: boolean }
  security_alerts: { count: number | null; available: boolean }
  evaluations: { count: number }
  data_sources: {
    red_team: DataSourceStatus
    blue_team_events: DataSourceStatus
    blue_team_alerts: DataSourceStatus
    purple_team: DataSourceStatus
  }
}

export interface Simulation {
  schema_version: string
  simulation_id: string
  scenario_id: string
  scenario_name: string
  protocol: string
  target: { ip: string; port: number }
  started_at: string
  ended_at: string
  status: string
  statistics: {
    attempted_count: number
    successful_send_count: number
    failed_send_count: number
  }
  description: string
}

export interface SimulationsResponse {
  count: number
  simulations: Simulation[]
}

export interface NetworkEvent {
  schema_version: string
  event_id: string
  capture_session_id: string
  observed_at: string
  source: {
    ip: string
    port: number | null
  }
  destination: {
    ip: string
    port: number | null
  }
  transport_protocol: 'TCP' | 'UDP' | 'ICMP' | 'OTHER'
  event_type: string
  processing_status: string
  processed_at?: string
  packet_length?: number
  protocol_metadata?: {
    tcp_flags?: string[]
    [key: string]: unknown
  }
}

export interface EventsResponse {
  total: number
  limit: number
  offset: number
  events: NetworkEvent[]
}

export interface SecurityAlert {
  schema_version: string
  alert_id: string
  rule_id: string
  rule_version: string
  severity: 'low' | 'medium' | 'high' | 'critical'
  title: string
  description: string
  detected_at: string
  event_ids: string[]
  evidence: {
    description: string
    event_ids: string[]
    observed_value: number | string
    expected_value: number | string
  }[]
}

export interface AlertRecord {
  alert: SecurityAlert
  status: 'new' | 'investigating' | 'resolved' | 'false_positive'
  assigned_to: string | null
  created_at: string
  updated_at: string
}

export interface AlertsResponse {
  total: number
  limit: number
  offset: number
  alerts: AlertRecord[]
}

export interface Evaluation {
  schema_version: string
  evaluation_id: string
  simulation_id: string
  evaluated_at: string
  correlation_status: 'matched' | 'partial' | 'unmatched' | 'inconclusive'
  attempted_activity: {
    attempted_count: number
    protocol: string
  }
  observed_activity: {
    observed_count: number
    event_ids: string[]
  }
  detection_result: {
    outcome: 'detected' | 'observed_not_detected' | 'not_observed' | 'inconclusive'
    detected_count: number
    alert_ids: string[]
  }
  metrics: {
    observation_rate: number
    detection_rate: number
  }
  limitations: string[]
  integrity_status: 'valid' | 'invalid' | 'missing'
}

export interface EvaluationsResponse {
  count: number
  limit: number
  offset: number
  evaluations: Evaluation[]
}


export type DemoType = 'tcp' | 'dns' | 'http'

export type DemoJobStatus =
  | 'queued'
  | 'running'
  | 'completed'
  | 'failed'

export interface DemoJobResult {
  demo_type: DemoType
  capture_session_id: string
  simulation: {
    simulation_id: string
    scenario_id: string
    status: string
    attempted_count: number
    successful_send_count: number
    failed_send_count: number
    manifest_path: string
  }
  capture: {
    path: string
    packets_captured: number
  }
  blue_team: {
    packets_processed: number
    packets_with_errors: number
    events_stored: number
    events_analyzed: number
    findings_created: number
    alerts_created: number
  }
  purple_team: {
    evaluation_id: string
    correlation_status: string
    outcome: string
    observation_rate: number
    detection_rate: number
    evaluation_path: string
    checksum: string
  }
}

export interface DemoJob {
  job_id: string
  demo_type: DemoType
  status: DemoJobStatus
  created_at: string
  started_at: string | null
  completed_at: string | null
  result: DemoJobResult | null
  error: string | null
}
