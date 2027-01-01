import { useEffect, useState } from 'react'
import {
  Activity,
  ChevronLeft,
  ChevronRight,
  RefreshCw,
  Search,
  X,
} from 'lucide-react'
import { getEvents } from '../lib/api'
import type { NetworkEvent } from '../types/api'

const PAGE_SIZE = 25

const protocols = ['ALL', 'TCP', 'UDP', 'ICMP', 'OTHER'] as const

const eventTypes = [
  { label: 'All event types', value: '' },
  { label: 'TCP packets', value: 'tcp_packet' },
  { label: 'UDP packets', value: 'udp_packet' },
  { label: 'DNS queries', value: 'dns_query' },
  { label: 'HTTP requests', value: 'http_request' },
  { label: 'Other', value: 'other' },
]

function formatTimestamp(value: string) {
  const date = new Date(value)

  if (Number.isNaN(date.getTime())) return value

  return date.toLocaleString()
}

function Endpoint({
  ip,
  port,
}: {
  ip: string
  port: number | null
}) {
  return (
    <span className="font-mono text-xs text-slate-300">
      {ip}
      <span className="text-slate-500">
        :{port ?? '—'}
      </span>
    </span>
  )
}

function EventExplorer() {
  const [events, setEvents] = useState<NetworkEvent[]>([])
  const [total, setTotal] = useState(0)
  const [offset, setOffset] = useState(0)

  const [protocol, setProtocol] =
    useState<(typeof protocols)[number]>('ALL')
  const [eventType, setEventType] = useState('')
  const [captureSessionId, setCaptureSessionId] = useState('')
  const [search, setSearch] = useState('')

  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [refreshKey, setRefreshKey] = useState(0)

  useEffect(() => {
    let active = true

    async function loadEvents() {
      try {
        setLoading(true)
        setError(null)

        const result = await getEvents(PAGE_SIZE, offset, {
          transport_protocol:
            protocol === 'ALL' ? undefined : protocol,
          event_type: eventType || undefined,
          capture_session_id: captureSessionId.trim() || undefined,
        })

        if (active) {
          setEvents(result.events)
          setTotal(result.total)
        }
      } catch (err) {
        if (active) {
          setError(
            err instanceof Error
              ? err.message
              : 'Unable to load network events.',
          )
        }
      } finally {
        if (active) setLoading(false)
      }
    }

    void loadEvents()

    return () => {
      active = false
    }
  }, [offset, protocol, eventType, captureSessionId, refreshKey])

  const filteredEvents = events.filter((event) => {
    const query = search.trim().toLowerCase()

    if (!query) return true

    return [
      event.event_id,
      event.capture_session_id,
      event.source.ip,
      event.destination.ip,
      event.event_type,
      event.transport_protocol,
      event.processing_status,
      ...(event.protocol_metadata?.tcp_flags ?? []),
    ]
      .join(' ')
      .toLowerCase()
      .includes(query)
  })

  const pageNumber = Math.floor(offset / PAGE_SIZE) + 1
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE))
  const start = total === 0 ? 0 : offset + 1
  const end = Math.min(offset + PAGE_SIZE, total)

  function resetFilters() {
    setProtocol('ALL')
    setEventType('')
    setCaptureSessionId('')
    setSearch('')
    setOffset(0)
  }

  return (
    <div>
      <div className="mb-7">
        <p className="mb-2 text-[10px] font-semibold tracking-[0.2em] text-cyan-400">
          INVESTIGATION / NETWORK TELEMETRY
        </p>
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-2xl font-semibold text-white">
              Event Explorer
            </h2>
            <p className="mt-2 text-sm text-slate-400">
              Inspect captured packets and investigate network activity
              collected by the Blue Team.
            </p>
          </div>

          <button
            onClick={() => setRefreshKey((value) => value + 1)}
            disabled={loading}
            className="inline-flex items-center gap-2 rounded-lg border border-white/[0.08] bg-[#101a2b] px-3 py-2 text-xs text-slate-300 transition hover:border-cyan-400/30 hover:text-cyan-300 disabled:opacity-50"
          >
            <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
            Refresh
          </button>
        </div>
      </div>

      <div className="mb-5 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-xl border border-white/[0.07] bg-[#101a2b] p-4">
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <Activity size={15} className="text-cyan-400" />
            Total captured events
          </div>
          <p className="mt-3 text-2xl font-semibold text-white">
            {loading && total === 0 ? '…' : total.toLocaleString()}
          </p>
          <p className="mt-1 text-[11px] text-slate-500">
            Matching backend records
          </p>
        </div>

        <div className="rounded-xl border border-white/[0.07] bg-[#101a2b] p-4">
          <div className="text-xs text-slate-400">Current page</div>
          <p className="mt-3 text-2xl font-semibold text-white">
            {pageNumber}
            <span className="ml-2 text-sm font-normal text-slate-500">
              / {totalPages}
            </span>
          </p>
          <p className="mt-1 text-[11px] text-slate-500">
            {start}–{end} of {total}
          </p>
        </div>

        <div className="rounded-xl border border-white/[0.07] bg-[#101a2b] p-4">
          <div className="text-xs text-slate-400">Events on this page</div>
          <p className="mt-3 text-2xl font-semibold text-white">
            {events.length}
          </p>
          <p className="mt-1 text-[11px] text-slate-500">
            Up to {PAGE_SIZE} records per page
          </p>
        </div>

        <div className="rounded-xl border border-white/[0.07] bg-[#101a2b] p-4">
          <div className="text-xs text-slate-400">Visible after search</div>
          <p className="mt-3 text-2xl font-semibold text-white">
            {filteredEvents.length}
          </p>
          <p className="mt-1 text-[11px] text-slate-500">
            Matching current page
          </p>
        </div>
      </div>

      <section className="mb-5 rounded-xl border border-white/[0.07] bg-[#101a2b] p-4">
        <div className="mb-4 flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-200">
            Investigation filters
          </h3>
          <button
            onClick={resetFilters}
            className="text-xs text-slate-500 transition hover:text-cyan-300"
          >
            Reset filters
          </button>
        </div>

        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
          <label className="text-xs text-slate-400">
            Search events
            <div className="mt-2 flex items-center gap-2 rounded-lg border border-white/[0.08] bg-[#080d18] px-3">
              <Search size={14} className="shrink-0 text-slate-500" />
              <input
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder="IP, event ID, flags..."
                className="min-w-0 flex-1 bg-transparent py-2.5 text-xs text-slate-200 outline-none placeholder:text-slate-600"
              />
              {search && (
                <button
                  onClick={() => setSearch('')}
                  aria-label="Clear search"
                  className="text-slate-500 hover:text-white"
                >
                  <X size={13} />
                </button>
              )}
            </div>
          </label>

          <label className="text-xs text-slate-400">
            Transport protocol
            <select
              value={protocol}
              onChange={(event) => {
                setProtocol(event.target.value as typeof protocol)
                setOffset(0)
              }}
              className="mt-2 w-full rounded-lg border border-white/[0.08] bg-[#080d18] px-3 py-2.5 text-xs text-slate-200 outline-none focus:border-cyan-400/40"
            >
              {protocols.map((item) => (
                <option key={item} value={item}>
                  {item === 'ALL' ? 'All protocols' : item}
                </option>
              ))}
            </select>
          </label>

          <label className="text-xs text-slate-400">
            Event type
            <select
              value={eventType}
              onChange={(event) => {
                setEventType(event.target.value)
                setOffset(0)
              }}
              className="mt-2 w-full rounded-lg border border-white/[0.08] bg-[#080d18] px-3 py-2.5 text-xs text-slate-200 outline-none focus:border-cyan-400/40"
            >
              {eventTypes.map((item) => (
                <option key={item.value} value={item.value}>
                  {item.label}
                </option>
              ))}
            </select>
          </label>

          <label className="text-xs text-slate-400">
            Capture session ID
            <input
              value={captureSessionId}
              onChange={(event) => {
                setCaptureSessionId(event.target.value)
                setOffset(0)
              }}
              placeholder="Filter by session UUID"
              className="mt-2 w-full rounded-lg border border-white/[0.08] bg-[#080d18] px-3 py-2.5 text-xs text-slate-200 outline-none placeholder:text-slate-600 focus:border-cyan-400/40"
            />
          </label>
        </div>
      </section>

      <section className="overflow-hidden rounded-xl border border-white/[0.07] bg-[#101a2b]">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[0.07] px-5 py-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-200">
              Captured network events
            </h3>
            <p className="mt-1 text-[11px] text-slate-500">
              Showing {filteredEvents.length} matching records on this page
            </p>
          </div>
          <span className="rounded-md border border-cyan-400/10 bg-cyan-400/[0.06] px-2 py-1 text-[10px] text-cyan-300">
            LIVE API DATA
          </span>
        </div>

        {error ? (
          <div className="px-5 py-12 text-center">
            <p className="text-sm text-rose-300">Could not load events</p>
            <p className="mt-2 text-xs text-slate-500">{error}</p>
            <button
              onClick={() => setRefreshKey((value) => value + 1)}
              className="mt-4 rounded-lg border border-white/[0.1] px-3 py-2 text-xs text-slate-300 hover:border-cyan-400/30"
            >
              Try again
            </button>
          </div>
        ) : loading ? (
          <div className="px-5 py-16 text-center text-xs text-slate-500">
            Loading captured network events…
          </div>
        ) : filteredEvents.length === 0 ? (
          <div className="px-5 py-16 text-center">
            <Search size={22} className="mx-auto mb-3 text-slate-600" />
            <p className="text-sm text-slate-300">No matching events found.</p>
            <p className="mt-2 text-xs text-slate-500">
              Try changing your filters or search terms.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[950px] text-left">
              <thead>
                <tr className="border-b border-white/[0.06] text-[10px] uppercase tracking-wider text-slate-500">
                  <th className="px-5 py-3 font-medium">Observed at</th>
                  <th className="px-5 py-3 font-medium">Source</th>
                  <th className="px-5 py-3 font-medium">Destination</th>
                  <th className="px-5 py-3 font-medium">Protocol</th>
                  <th className="px-5 py-3 font-medium">Event type</th>
                  <th className="px-5 py-3 font-medium">Length</th>
                  <th className="px-5 py-3 font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.04]">
                {filteredEvents.map((event) => (
                  <tr
                    key={event.event_id}
                    className="transition hover:bg-white/[0.02]"
                  >
                    <td className="whitespace-nowrap px-5 py-3 text-xs text-slate-400">
                      {formatTimestamp(event.observed_at)}
                    </td>
                    <td className="px-5 py-3">
                      <Endpoint
                        ip={event.source.ip}
                        port={event.source.port}
                      />
                    </td>
                    <td className="px-5 py-3">
                      <Endpoint
                        ip={event.destination.ip}
                        port={event.destination.port}
                      />
                    </td>
                    <td className="px-5 py-3">
                      <span className="rounded-md border border-white/[0.08] bg-white/[0.03] px-2 py-1 text-[10px] font-semibold text-cyan-300">
                        {event.transport_protocol}
                      </span>
                    </td>
                    <td className="px-5 py-3 text-xs text-slate-300">
                      {event.event_type}
                      {event.protocol_metadata?.tcp_flags &&
                        event.protocol_metadata.tcp_flags.length > 0 && (
                          <p className="mt-1 font-mono text-[10px] text-slate-500">
                            {event.protocol_metadata.tcp_flags.join(' · ')}
                          </p>
                        )}
                    </td>
                    <td className="px-5 py-3 text-xs tabular-nums text-slate-400">
                      {event.packet_length != null
                        ? `${event.packet_length} B`
                        : '—'}
                    </td>
                    <td className="px-5 py-3">
                      <span className="rounded-md bg-emerald-400/[0.07] px-2 py-1 text-[10px] text-emerald-300">
                        {event.processing_status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.07] px-5 py-4">
          <p className="text-[11px] text-slate-500">
            {start}–{end} of {total} events
          </p>
          <div className="flex items-center gap-3">
            <button
              onClick={() => setOffset((value) => Math.max(0, value - PAGE_SIZE))}
              disabled={offset === 0 || loading}
              className="inline-flex items-center gap-1 rounded-lg border border-white/[0.08] px-3 py-2 text-xs text-slate-300 hover:border-cyan-400/30 disabled:cursor-not-allowed disabled:opacity-30"
            >
              <ChevronLeft size={14} />
              Previous
            </button>
            <span className="text-xs tabular-nums text-slate-500">
              {pageNumber} / {totalPages}
            </span>
            <button
              onClick={() => setOffset((value) => value + PAGE_SIZE)}
              disabled={offset + PAGE_SIZE >= total || loading}
              className="inline-flex items-center gap-1 rounded-lg border border-white/[0.08] px-3 py-2 text-xs text-slate-300 hover:border-cyan-400/30 disabled:cursor-not-allowed disabled:opacity-30"
            >
              Next
              <ChevronRight size={14} />
            </button>
          </div>
        </div>
      </section>
    </div>
  )
}

export default EventExplorer
