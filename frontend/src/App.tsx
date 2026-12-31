import { useState } from 'react'
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  Bell,
  ChevronDown,
  CircleDot,
  Command,
  Crosshair,
  Database,
  FileSearch,
  Fingerprint,
  Gauge,
  LayoutDashboard,
  Menu,
  Network,
  Radio,
  Shield,
  ShieldCheck,
  ShieldHalf,
  Terminal,
  X,
} from 'lucide-react'

type Page = 'Overview' | 'Red Team' | 'Blue Team' | 'Purple Team' | 'Event Explorer'

const navigation = [
  { name: 'Overview' as Page, icon: LayoutDashboard, section: 'WORKSPACE' },
  { name: 'Red Team' as Page, icon: Crosshair, section: 'TEAMS' },
  { name: 'Blue Team' as Page, icon: ShieldCheck, section: 'TEAMS' },
  { name: 'Purple Team' as Page, icon: ShieldHalf, section: 'TEAMS' },
  { name: 'Event Explorer' as Page, icon: FileSearch, section: 'ANALYSIS' },
]

const teamDetails: Record<string, { subtitle: string; description: string; icon: typeof Shield; color: string }> = {
  'Red Team': {
    subtitle: 'OFFENSIVE SECURITY',
    description: 'Manage authorized simulations and inspect generated activity.',
    icon: Crosshair,
    color: 'text-rose-400',
  },
  'Blue Team': {
    subtitle: 'DEFENSIVE SECURITY',
    description: 'Monitor network events, detection findings and security alerts.',
    icon: ShieldCheck,
    color: 'text-cyan-400',
  },
  'Purple Team': {
    subtitle: 'SECURITY VALIDATION',
    description: 'Correlate simulations with observations and evaluate detection coverage.',
    icon: ShieldHalf,
    color: 'text-violet-400',
  },
}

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

function MetricCard({ title, icon: Icon }: { title: string; icon: typeof Activity }) {
  return (
    <div className="rounded-xl border border-white/[0.07] bg-[#101a2b] p-5">
      <div className="flex items-center justify-between">
        <span className="text-xs text-slate-400">{title}</span>
        <Icon size={17} className="text-slate-500" />
      </div>
      <div className="mt-5 text-xl font-semibold text-slate-300">—</div>
      <p className="mt-1 text-[11px] text-slate-600">Waiting for backend data</p>
    </div>
  )
}

function Overview() {
  return (
    <>
      <div className="mb-7">
        <p className="mb-2 text-[10px] font-semibold tracking-[0.2em] text-cyan-400">SECURITY OPERATIONS CENTER</p>
        <h2 className="text-2xl font-semibold tracking-tight text-white">System Overview</h2>
        <p className="mt-2 text-sm text-slate-400">Your security lab, all three teams in one place.</p>
      </div>

      <div className="mb-7 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard title="Simulations" icon={Crosshair} />
        <MetricCard title="Network Events" icon={Network} />
        <MetricCard title="Security Alerts" icon={AlertTriangle} />
        <MetricCard title="Evaluations" icon={Gauge} />
      </div>

      <div className="mb-6 grid gap-5 xl:grid-cols-[1.6fr_1fr]">
        <section className="rounded-xl border border-white/[0.07] bg-[#101a2b] p-5">
          <div className="mb-5 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-slate-200">Security Activity</h3>
              <p className="mt-1 text-xs text-slate-500">Network and detection activity over time</p>
            </div>
            <Activity size={18} className="text-cyan-400" />
          </div>
          <div className="flex min-h-48 flex-col items-center justify-center rounded-lg border border-dashed border-white/[0.08] text-center">
            <Radio size={25} className="mb-3 text-slate-600" />
            <p className="text-sm text-slate-400">No activity data connected</p>
            <p className="mt-1 text-xs text-slate-600">Charts will appear when the API is connected.</p>
          </div>
        </section>

        <section className="rounded-xl border border-white/[0.07] bg-[#101a2b] p-5">
          <div className="mb-5 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-slate-200">Team Status</h3>
              <p className="mt-1 text-xs text-slate-500">Operational components</p>
            </div>
            <Shield size={18} className="text-cyan-400" />
          </div>
          <div className="space-y-5">
            {[
              { name: 'Red Team', detail: 'Simulation engine', icon: Crosshair, color: 'text-rose-400' },
              { name: 'Blue Team', detail: 'Detection engine', icon: ShieldCheck, color: 'text-cyan-400' },
              { name: 'Purple Team', detail: 'Evaluation engine', icon: ShieldHalf, color: 'text-violet-400' },
            ].map((team) => {
              const Icon = team.icon
              return (
                <div key={team.name} className="flex items-center gap-3">
                  <div className={`flex h-9 w-9 items-center justify-center rounded-lg bg-white/[0.04] ${team.color}`}>
                    <Icon size={17} />
                  </div>
                  <div className="min-w-0 flex-1">
                    <p className="text-xs font-medium text-slate-200">{team.name}</p>
                    <p className="mt-1 text-[11px] text-slate-500">{team.detail}</p>
                  </div>
                  <span className="rounded-md bg-amber-400/[0.08] px-2 py-1 text-[10px] text-amber-400">API pending</span>
                </div>
              )
            })}
          </div>
        </section>
      </div>

      <section className="rounded-xl border border-white/[0.07] bg-[#101a2b] p-5">
        <div className="mb-4 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-200">Recent Activity</h3>
            <p className="mt-1 text-xs text-slate-500">Latest events across CyberSentinel</p>
          </div>
          <button className="flex items-center gap-1 text-xs text-cyan-400">
            View events <ArrowUpRight size={14} />
          </button>
        </div>
        <div className="flex min-h-24 flex-col items-center justify-center text-center">
          <Database size={22} className="mb-2 text-slate-600" />
          <p className="text-xs text-slate-500">No recent activity available yet.</p>
        </div>
      </section>
    </>
  )
}

function TeamPage({ page }: { page: string }) {
  const team = teamDetails[page]
  const Icon = team.icon

  return (
    <div>
      <p className="mb-2 text-[10px] font-semibold tracking-[0.2em] text-cyan-400">{team.subtitle}</p>
      <div className="flex items-center gap-3">
        <Icon size={27} className={team.color} />
        <h2 className="text-2xl font-semibold text-white">{page}</h2>
      </div>
      <p className="mt-3 text-sm text-slate-400">{team.description}</p>

      <div className="mt-8 rounded-xl border border-white/[0.07] bg-[#101a2b] p-8 text-center">
        <CircleDot size={26} className="mx-auto mb-3 text-slate-600" />
        <h3 className="text-sm font-medium text-slate-300">{page} workspace</h3>
        <p className="mx-auto mt-2 max-w-md text-xs leading-relaxed text-slate-500">
          This workspace is ready for integration. We'll connect it to the existing Python {page.toLowerCase()} modules and display real project data here.
        </p>
        <span className="mt-5 inline-flex rounded-md bg-amber-400/[0.08] px-3 py-1.5 text-[10px] text-amber-400">
          Backend integration pending
        </span>
      </div>
    </div>
  )
}

function EventExplorer() {
  return (
    <div>
      <p className="mb-2 text-[10px] font-semibold tracking-[0.2em] text-cyan-400">INVESTIGATION</p>
      <h2 className="text-2xl font-semibold text-white">Event Explorer</h2>
      <p className="mt-2 text-sm text-slate-400">Search and investigate captured network events.</p>
      <div className="mt-8 rounded-xl border border-white/[0.07] bg-[#101a2b] p-8 text-center">
        <FileSearch size={27} className="mx-auto mb-3 text-slate-600" />
        <p className="text-sm text-slate-300">Event search is not connected yet.</p>
        <p className="mt-2 text-xs text-slate-500">We'll connect this view to the SQLite event store through FastAPI.</p>
      </div>
    </div>
  )
}

function App() {
  const [page, setPage] = useState<Page>('Overview')
  const [mobileOpen, setMobileOpen] = useState(false)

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
              <span className="text-[10px] text-amber-300">API disconnected</span>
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
          {page === 'Overview' && <Overview />}
          {teamDetails[page] && <TeamPage page={page} />}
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
