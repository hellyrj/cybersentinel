import { lazy, Suspense, useEffect, useState } from 'react'
import { getOverview, getSimulations } from './lib/api'
import RedTeamPage from './components/RedTeamPage'
import BlueTeamPage from './components/BlueTeamPage'
import PurpleTeamPage from './components/PurpleTeamPage'
import EventExplorer from './components/EventExplorer'
import type { OverviewResponse, DataSourceStatus, Simulation } from './types/api'
import DemoCenter from './components/DemoCenter'

const SimulationTrafficChart = lazy(
  () => import('./components/SimulationTrafficChart'),
)
import {
  Activity,
  AlertTriangle,
  Bell,
  ChevronDown,
  Command,
  Crosshair,
  Database,
  FileSearch,
  Fingerprint,
  FlaskConical,
  Gauge,
  LayoutDashboard,
  Menu,
  Network,
  Shield,
  ShieldCheck,
  ShieldHalf,
  Terminal,
  X,
} from 'lucide-react'

type Page = 'Overview' | 'Red Team' | 'Blue Team' | 'Purple Team' | 'Event Explorer' | 'Demo Center'

const navigation = [
  { name: 'Overview' as Page, icon: LayoutDashboard, section: 'WORKSPACE' },
  { name: 'Demo Center' as Page, icon: FlaskConical, section: 'WORKSPACE' },
  { name: 'Red Team' as Page, icon: Crosshair, section: 'TEAMS' },
  { name: 'Blue Team' as Page, icon: ShieldCheck, section: 'TEAMS' },
  { name: 'Purple Team' as Page, icon: ShieldHalf, section: 'TEAMS' },
  { name: 'Event Explorer' as Page, icon: FileSearch, section: 'ANALYSIS' },
]

function Sidebar({
  page,
  setPage,
  mobileOpen,
  setMobileOpen,
}: {
  page: Page
  setPage: (page: Page) => void
  mobileOpen: boolean
  setMobileOpen: (open: boolean) => void
}) {
  return (
    <>
      {mobileOpen && (
        <button
          className="fixed inset-0 z-40 bg-black/60 lg:hidden"
          aria-label="Close navigation"
          onClick={() => setMobileOpen(false)}
        />
      )}

      <aside className={`fixed inset-y-0 left-0 z-50 flex w-64 flex-col border-r border-white/[0.07] bg-[#0b1220] transition-transform duration-200 lg:translate-x-0 ${mobileOpen ? 'translate-x-0' : '-translate-x-full'}`}>
        <div className="flex h-[76px] items-center justify-between border-b border-white/[0.07] px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-cyan-400/10 text-cyan-400">
              <Fingerprint size={22} />
            </div>
            <div>
              <h1 className="text-[15px] font-bold tracking-wide text-white">CyberSentinel</h1>
              <p className="text-[10px] tracking-[0.2em] text-slate-500">PURPLE TEAM LAB</p>
            </div>
          </div>
          <button className="text-slate-500 lg:hidden" onClick={() => setMobileOpen(false)}>
            <X size={19} />
          </button>
        </div>

        <div className="px-4 py-6">
          <div className="mb-3 flex items-center justify-between px-3">
            <span className="text-[10px] font-semibold tracking-[0.18em] text-slate-500">NAVIGATION</span>
            <Command size={13} className="text-slate-600" />
          </div>

          {['WORKSPACE', 'TEAMS', 'ANALYSIS'].map((section) => (
            <div key={section} className="mb-5">
              <p className="mb-2 px-3 text-[10px] font-semibold tracking-[0.16em] text-slate-600">{section}</p>
              <div className="space-y-1">
                {navigation.filter((item) => item.section === section).map((item) => {
                  const Icon = item.icon
                  const active = page === item.name
                  return (
                    <button
                      key={item.name}
                      onClick={() => {
                        setPage(item.name)
                        setMobileOpen(false)
                      }}
                      className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-left text-[13px] transition ${
                        active
                          ? 'border border-cyan-400/10 bg-cyan-400/[0.09] font-medium text-cyan-300'
                          : 'text-slate-400 hover:bg-white/[0.04] hover:text-slate-200'
                      }`}
                    >
                      <Icon size={17} />
                      {item.name}
                      {active && <span className="ml-auto h-1.5 w-1.5 rounded-full bg-cyan-400" />}
                    </button>
                  )
                })}
              </div>
            </div>
          ))}
        </div>

        <div className="mt-auto p-4">
          <div className="rounded-xl border border-white/[0.07] bg-[#101b2d] p-4">
            <div className="mb-3 flex items-center gap-2">
              <Terminal size={15} className="text-cyan-400" />
              <span className="text-xs font-semibold text-slate-200">Lab environment</span>
            </div>
            <div className="flex items-center gap-2 text-[11px] text-slate-400">
              <span className="h-1.5 w-1.5 rounded-full bg-amber-400" />
              Backend connection pending
            </div>
            <p className="mt-2 text-[10px] leading-relaxed text-slate-600">
              Local development environment
            </p>
          </div>
          <p className="mt-4 px-2 text-[10px] text-slate-600">CYBERSENTINEL v0.1.0</p>
        </div>
      </aside>
    </>
  )
}

function MetricCard({
  title,
  icon: Icon,
  value,
  description,
}: {
  title: string
  icon: typeof Activity
  value: string
  description: string
}) {
  return (
    <div className="rounded-xl border border-white/[0.07] bg-[#101a2b] p-5">
      <div className="flex items-center justify-between">
        <span className="text-xs text-slate-400">{title}</span>
        <Icon size={17} className="text-slate-500" />
      </div>
      <div className="mt-5 text-xl font-semibold text-slate-200">{value}</div>
      <p className="mt-1 text-[11px] text-slate-500">{description}</p>
    </div>
  )
}

function getTeamStatus(status: DataSourceStatus) {
  if (status === 'available') {
    return {
      label: 'Available',
      className: 'bg-emerald-400/[0.08] text-emerald-400',
    }
  }

  if (status === 'unavailable') {
    return {
      label: 'Unavailable',
      className: 'bg-amber-400/[0.08] text-amber-400',
    }
  }

  return {
    label: 'Data missing',
    className: 'bg-slate-400/[0.08] text-slate-400',
  }
}

function Overview({
  data,
  loading,
  error,
  simulationRecords,
  simulationsLoading,
  simulationsError,
}: {
  data: OverviewResponse | null
  loading: boolean
  error: string | null
  simulationRecords: Simulation[]
  simulationsLoading: boolean
  simulationsError: string | null
}) {
  const simulations = data?.simulations

  const teams: {
    name: string
    detail: string
    icon: typeof Shield
    color: string
    status?: DataSourceStatus
  }[] = [
    {
      name: 'Red Team',
      detail: 'Simulation engine',
      icon: Crosshair,
      color: 'text-rose-400',
      status: data?.data_sources.red_team,
    },
    {
      name: 'Blue Team',
      detail: 'Network events and alerts',
      icon: ShieldCheck,
      color: 'text-cyan-400',
      status: data
        ? data.data_sources.blue_team_events === 'available' &&
          data.data_sources.blue_team_alerts === 'available'
          ? 'available'
          : data.data_sources.blue_team_events === 'unavailable' ||
              data.data_sources.blue_team_alerts === 'unavailable'
            ? 'unavailable'
            : 'missing'
        : undefined,
    },
    {
      name: 'Purple Team',
      detail: 'Evaluation engine',
      icon: ShieldHalf,
      color: 'text-violet-400',
      status: data?.data_sources.purple_team,
    },
  ]
  return (
    <>
      <div className="mb-7">
        <p className="mb-2 text-[10px] font-semibold tracking-[0.2em] text-cyan-400">SECURITY OPERATIONS CENTER</p>
        <h2 className="text-2xl font-semibold tracking-tight text-white">System Overview</h2>
        <p className="mt-2 text-sm text-slate-400">Your security lab, all three teams in one place.</p>
      </div>

      <div className="mb-7 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          title="Simulations"
          icon={Crosshair}
          value={loading ? '…' : simulations ? String(simulations.count) : '—'}
          description={
            loading
              ? 'Loading simulation data'
              : simulations
                ? `${simulations.completed} completed · ${simulations.attempted} attempts`
                : 'Simulation data unavailable'
          }
        />
        <MetricCard
          title="Network Events"
          icon={Network}
          value={
            loading
              ? '…'
              : !data || data.network_events.count === null
                ? '—'
                : String(data.network_events.count)
          }
          description={
            data?.network_events.available
              ? 'Captured network events'
              : 'Event store not connected'
          }
        />
        <MetricCard
          title="Security Alerts"
          icon={AlertTriangle}
          value={
            loading
              ? '…'
              : !data || data.security_alerts.count === null
                ? '—'
                : String(data.security_alerts.count)
          }
          description={
            data?.security_alerts.available
              ? 'Recorded security alerts'
              : 'Alert store not connected'
          }
        />
        <MetricCard
          title="Evaluations"
          icon={Gauge}
          value={loading ? '…' : data ? String(data.evaluations.count) : '—'}
          description={
            loading
              ? 'Loading evaluation data'
              : data
                ? 'Recorded evaluations'
                : 'Evaluation data unavailable'
          }
        />
      </div>

      {error && (
        <div
          role="alert"
          className="mb-6 rounded-lg border border-rose-400/20 bg-rose-400/[0.06] px-4 py-3 text-xs text-rose-300"
        >
          Could not load dashboard data: {error}
        </div>
      )}

      <div className="mb-6 grid gap-5 xl:grid-cols-[1.6fr_1fr]">
        <Suspense
          fallback={
            <section className="rounded-xl border border-white/[0.07] bg-[#101a2b] p-5">
              <div className="flex min-h-60 items-center justify-center text-xs text-slate-500">
                Loading chart component…
              </div>
            </section>
          }
        >
          <SimulationTrafficChart
            simulationRecords={simulationRecords}
            simulationsLoading={simulationsLoading}
            simulationsError={simulationsError}
          />
        </Suspense>

        <section className="rounded-xl border border-white/[0.07] bg-[#101a2b] p-5">
          <div className="mb-5 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-slate-200">Team Status</h3>
              <p className="mt-1 text-xs text-slate-500">Operational components</p>
            </div>
            <Shield size={18} className="text-cyan-400" />
          </div>
          <div className="space-y-5">
            {teams.map((team) => {
              const Icon = team.icon
              const status = team.status ? getTeamStatus(team.status) : null
              return (
                <div key={team.name} className="flex items-center gap-3">
                  <div className={`flex h-9 w-9 items-center justify-center rounded-lg bg-white/[0.04] ${team.color}`}>
                    <Icon size={17} />
                  </div>
                  <div className="min-w-0 flex-1">
                    <p className="text-xs font-medium text-slate-200">{team.name}</p>
                    <p className="mt-1 text-[11px] text-slate-500">{team.detail}</p>
                  </div>
                  <span className={`rounded-md px-2 py-1 text-[10px] ${status?.className ?? 'bg-slate-400/[0.08] text-slate-400'}`}>
                    {loading ? 'Loading' : status?.label ?? 'Unknown'}
                  </span>
                </div>
              )
            })}
          </div>
        </section>
      </div>

      <section className="rounded-xl border border-white/[0.07] bg-[#101a2b] p-5">
        <div className="mb-5 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-200">Recent Simulations</h3>
            <p className="mt-1 text-xs text-slate-500">
              Latest recorded Red Team runs
            </p>
          </div>
          <span className="text-[10px] text-slate-500">
            {simulationsLoading ? 'Loading…' : `${simulationRecords.length} records`}
          </span>
        </div>

        {simulationsLoading ? (
          <div className="flex min-h-24 items-center justify-center text-xs text-slate-500">
            Loading recent simulations…
          </div>
        ) : simulationsError ? (
          <div role="alert" className="py-6 text-center text-xs text-rose-300">
            Could not load recent simulations: {simulationsError}
          </div>
        ) : simulationRecords.length === 0 ? (
          <div className="flex min-h-24 flex-col items-center justify-center text-center">
            <Database size={22} className="mb-2 text-slate-600" />
            <p className="text-xs text-slate-500">No simulation records available yet.</p>
          </div>
        ) : (
          <div className="divide-y divide-white/[0.06]">
            {simulationRecords.slice(0, 5).map((simulation) => {
              const stats = simulation.statistics
              const completed = simulation.status.toLowerCase() === 'completed'

              return (
                <div
                  key={simulation.simulation_id}
                  className="flex flex-col gap-3 py-4 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <p className="text-sm font-medium text-slate-200">
                        {simulation.scenario_name}
                      </p>
                      <span className="rounded bg-white/[0.05] px-2 py-0.5 text-[10px] text-slate-400">
                        {simulation.scenario_id}
                      </span>
                      <span
                        className={`rounded px-2 py-0.5 text-[10px] ${
                          completed
                            ? 'bg-emerald-400/[0.08] text-emerald-400'
                            : 'bg-amber-400/[0.08] text-amber-400'
                        }`}
                      >
                        {simulation.status}
                      </span>
                    </div>

                    <p className="mt-1 text-[11px] text-slate-500">
                      {simulation.protocol} · {simulation.target.ip}:{simulation.target.port}
                    </p>
                    <p className="mt-1 text-[10px] text-slate-600">
                      {new Date(simulation.started_at).toLocaleString([], {
                        month: 'short',
                        day: 'numeric',
                        hour: '2-digit',
                        minute: '2-digit',
                      })}
                    </p>
                  </div>

                  <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] tabular-nums">
                    <span className="text-slate-400">
                      Attempts <strong className="text-slate-200">{stats.attempted_count}</strong>
                    </span>
                    <span className="text-cyan-400">
                      Sent <strong>{stats.successful_send_count}</strong>
                    </span>
                    <span className="text-rose-400">
                      Failed <strong>{stats.failed_send_count}</strong>
                    </span>
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </section>
    </>
  )
}


function App() {
  const [page, setPage] = useState<Page>('Overview')
  const [mobileOpen, setMobileOpen] = useState(false)
  const [overview, setOverview] = useState<OverviewResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [simulationRecords, setSimulationRecords] = useState<Simulation[]>([])
  const [simulationsLoading, setSimulationsLoading] = useState(true)
  const [simulationsError, setSimulationsError] = useState<string | null>(null)

  useEffect(() => {
    async function loadOverview() {
      try {
        setLoading(true)
        setError(null)
        const result = await getOverview()
        setOverview(result)
      } catch (err) {
        setError(
          err instanceof Error ? err.message : 'An unexpected error occurred',
        )
      } finally {
        setLoading(false)
      }
    }

    void loadOverview()
  }, [])

  useEffect(() => {
    async function loadSimulations() {
      try {
        setSimulationsLoading(true)
        setSimulationsError(null)

        const result = await getSimulations()
        setSimulationRecords(result.simulations)
      } catch (err) {
        setSimulationsError(
          err instanceof Error ? err.message : 'An unexpected error occurred',
        )
      } finally {
        setSimulationsLoading(false)
      }
    }

    void loadSimulations()
  }, [])

  return (
    <div className="min-h-screen bg-[#080d18] text-slate-200">
      <Sidebar
        page={page}
        setPage={setPage}
        mobileOpen={mobileOpen}
        setMobileOpen={setMobileOpen}
      />

      <div className="min-h-screen lg:pl-64">
        <header className="sticky top-0 z-30 flex h-[76px] items-center justify-between border-b border-white/[0.07] bg-[#080d18]/90 px-5 backdrop-blur-xl sm:px-8">
          <div className="flex items-center gap-3">
            <button
              className="text-slate-400 lg:hidden"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation"
            >
              <Menu size={21} />
            </button>
            <div>
              <p className="text-[10px] text-slate-500">CYBERSENTINEL / LAB</p>
              <p className="mt-1 text-xs font-medium text-slate-200">{page}</p>
            </div>
          </div>

          <div className="flex items-center gap-4">
            <div className="hidden items-center gap-2 rounded-full border border-amber-400/10 bg-amber-400/[0.06] px-3 py-2 sm:flex">
              <span className="h-1.5 w-1.5 rounded-full bg-amber-400" />
              <span className={`text-[10px] ${error ? 'text-rose-300' : loading ? 'text-amber-300' : 'text-emerald-300'}`}>
                {error ? 'API error' : loading ? 'Connecting…' : 'API connected'}
              </span>
            </div>
            <button className="relative text-slate-400" aria-label="Notifications">
              <Bell size={18} />
              <span className="absolute -right-1 -top-1 h-1.5 w-1.5 rounded-full bg-cyan-400" />
            </button>
            <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-white/[0.08] bg-[#152238] text-xs font-semibold text-cyan-300">
              CS
            </div>
            <ChevronDown size={14} className="hidden text-slate-500 sm:block" />
          </div>
        </header>

        <main className="mx-auto max-w-[1500px] p-5 sm:p-8">
          {page === 'Overview' && (
            <Overview
              data={overview}
              loading={loading}
              error={error}
              simulationRecords={simulationRecords}
              simulationsLoading={simulationsLoading}
              simulationsError={simulationsError}
            />
          )}
          {page === 'Demo Center' && <DemoCenter />}

          {page === 'Red Team' && (
            <RedTeamPage
              simulations={simulationRecords}
              loading={simulationsLoading}
              error={simulationsError}
            />
          )}
          {page === 'Blue Team' && <BlueTeamPage />}
          {page === 'Purple Team' && <PurpleTeamPage />}
          {page === 'Event Explorer' && <EventExplorer />}
          <footer className="mt-10 border-t border-white/[0.06] pt-5 text-[10px] text-slate-600">
            CYBERSENTINEL SECURITY LAB <span className="mx-2">·</span> LOCAL ENVIRONMENT <span className="mx-2">·</span> VERSION 0.1.0
          </footer>
        </main>
      </div>
    </div>
  )
}

export default App
