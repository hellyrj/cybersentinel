
import type {
  AlertsResponse,
  DemoJob,
  DemoType,
  EvaluationsResponse,
  EventsResponse,
  OverviewResponse,
  SimulationsResponse,
} from '../types/api'

async function request<T>(
  endpoint: string,
  options?: RequestInit,
): Promise<T> {
  const response = await fetch(endpoint, options)

  if (!response.ok) {
    let message = `Request failed (${response.status})`

    try {
      const body = await response.json()
      message = body.detail ?? message
    } catch {
      // Keep the HTTP status message if the response isn't JSON.
    }

    throw new Error(message)
  }

  return response.json() as Promise<T>
}

function buildQuery(
  params: Record<string, string | number | undefined>,
): string {
  const query = new URLSearchParams()

  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) {
      query.set(key, String(value))
    }
  }

  const result = query.toString()
  return result ? `?${result}` : ''
}

export function getOverview(): Promise<OverviewResponse> {
  return request('/api/overview')
}

export function getSimulations(): Promise<SimulationsResponse> {
  return request('/api/simulations')
}

export function getEvents(
  limit = 25,
  offset = 0,
  filters: {
    transport_protocol?: 'TCP' | 'UDP' | 'ICMP' | 'OTHER'
    event_type?: string
    capture_session_id?: string
  } = {},
): Promise<EventsResponse> {
  const query = buildQuery({ limit, offset, ...filters })
  return request(`/api/events${query}`)
}

export function getAlerts(
  limit = 25,
  offset = 0,
  filters: {
    severity?: 'low' | 'medium' | 'high' | 'critical'
    status?: 'new' | 'investigating' | 'resolved' | 'false_positive'
    rule_id?: string
  } = {},
): Promise<AlertsResponse> {
  const query = buildQuery({ limit, offset, ...filters })
  return request(`/api/alerts${query}`)
}

export function getEvaluations(
  limit = 25,
  offset = 0,
  filters: {
    correlation_status?: 'matched' | 'partial' | 'unmatched' | 'inconclusive'
    detection_outcome?: 'detected' | 'observed_not_detected' | 'not_observed' | 'inconclusive'
    integrity_status?: 'valid' | 'invalid' | 'missing'
  } = {},
): Promise<EvaluationsResponse> {
  const query = buildQuery({ limit, offset, ...filters })
  return request(`/api/evaluations${query}`)
}

// Start a predefined local security demonstration.
export function startDemo(demoType: DemoType): Promise<DemoJob> {
  return request(`/api/demos/${demoType}`, {
    method: 'POST',
  })
}

// Check the progress and result of a demonstration.
export function getDemoJob(jobId: string): Promise<DemoJob> {
  return request(
    `/api/demos/${encodeURIComponent(jobId)}`,
  )
}
