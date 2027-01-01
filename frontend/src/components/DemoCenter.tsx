
import { useEffect, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  CircleDot,
  Clock,
  Database,
  FlaskConical,
  Loader2,
  Play,
  Radio,
  Shield,
  ShieldCheck,
  SquareActivity,
  Wifi,
  XCircle,
} from 'lucide-react'

import { getDemoJob, startDemo } from '../lib/api'
import type { DemoJob, DemoType } from '../types/api'

const demos: {
  id: DemoType
  title: string
  description: string
  target: string
  icon: typeof Wifi
  color: string
}[] = [
  {
    id: 'tcp',
    title: 'TCP Connection Burst',
    description: 'Simulates a burst of TCP connection attempts and checks whether Blue Team detects the unusual activity.',
    target: '127.0.0.1:8080',
    icon: Wifi,
    color: 'cyan',
  },
  {
    id: 'dns',
    title: 'DNS Query Burst',
    description: 'Generates repeated DNS queries to the local demo responder and analyzes the captured traffic.',
    target: '127.0.0.1:53535',
    icon: Radio,
    color: 'violet',
  },
  {
    id: 'http',
    title: 'HTTP Request Burst',
    description: 'Sends repeated HTTP requests to the local demo service and evaluates the resulting security alerts.',
    target: '127.0.0.1:8080',
    icon: Activity,
    color: 'rose',
  },
]

function StatusBadge({ status }: { status: DemoJob['status'] }) {
  const styles = {
    queued: 'text-amber-400 bg-amber-400/10',
    running: 'text-cyan-400 bg-cyan-400/10',
    completed: 'text-emerald-400 bg-emerald-400/10',
    failed: 'text-rose-400 bg-rose-400/10',
  }

  const labels = {
    queued: 'Queued',
    running: 'Running',
    completed: 'Completed',
    failed: 'Failed',
  }

  return (
    <span className={`inline-flex items-center gap-2 rounded-full px-3 py-1 text-xs font-medium ${styles[status]}`}>
      {status === 'running' || status === 'queued' ? (
        <Loader2 size={13} className="animate-spin" />
      ) : status === 'completed' ? (
        <CheckCircle2 size={13} />
      ) : (
        <XCircle size={13} />
      )}
      {labels[status]}
    </span>
  )
}

function ResultMetric({
  label,
  value,
  icon: Icon,
}: {
  label: string
  value: string | number
  icon: typeof Activity
}) {
  return (
    <div className="rounded-xl border border-white/[0.06] bg-white/[0.025] p-4">
      <div className="mb-3 flex items-center gap-2 text-slate-400">
        <Icon size={15} />
        <span className="text-xs">{label}</span>
      </div>
      <p className="text-2xl font-semibold text-white">{value}</p>
    </div>
  )
}

export default function DemoCenter() {
  const [job, setJob] = useState<DemoJob | null>(null)
  const [starting, setStarting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const isActive =
    starting || job?.status === 'queued' || job?.status === 'running'

  async function handleStartDemo(demoType: DemoType) {
    if (isActive) return

    setStarting(true)
    setError(null)
    setJob(null)

    try {
      const newJob = await startDemo(demoType)
      setJob(newJob)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not start the demo.')
    } finally {
      setStarting(false)
    }
  }


  useEffect(() => {
    if (!job || (job.status !== 'queued' && job.status !== 'running')) {
      return
    }

    let cancelled = false
    let timeoutId: ReturnType<typeof setTimeout> | undefined

    const jobId = job.job_id

    const poll = async () => {
      try {
        const updatedJob = await getDemoJob(jobId)

        if (cancelled) return

        setJob(updatedJob)

        if (updatedJob.status === 'queued' || updatedJob.status === 'running') {
          timeoutId = setTimeout(poll, 1000)
        }
      } catch (err) {
        if (!cancelled) {
          setError(
            err instanceof Error
              ? `Status check failed: ${err.message}`
              : 'Could not retrieve demo status.',
          )
          timeoutId = setTimeout(poll, 2000)
        }
      }
    }

    timeoutId = setTimeout(poll, 1000)

    return () => {
      cancelled = true
      if (timeoutId) clearTimeout(timeoutId)
    }
  }, [job])

  const selectedDemo = demos.find((demo) => demo.id === job?.demo_type)
  const result = job?.result

  return (
    <div className="space-y-8">
      <div>
        <div className="mb-2 flex items-center gap-2 text-cyan-400">
          <FlaskConical size={18} />
          <span className="text-xs font-semibold uppercase tracking-[0.2em]">
            Demonstration Environment
          </span>
        </div>
        <h1 className="text-2xl font-semibold text-white">Demo Center</h1>
        <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-400">
          Execute controlled security scenarios and watch the Red Team,
          Blue Team, and Purple Team pipelines work together.
        </p>
      </div>

      <div className="rounded-2xl border border-cyan-400/20 bg-cyan-400/[0.04] p-4">
        <div className="flex gap-3">
          <ShieldCheck className="mt-0.5 shrink-0 text-cyan-400" size={19} />
          <div>
            <p className="text-sm font-medium text-white">Controlled local lab</p>
            <p className="mt-1 text-xs leading-5 text-slate-400">
              These buttons run predefined scenarios against authorized
              localhost services only. They do not execute arbitrary terminal
              commands or accept external targets.
            </p>
          </div>
        </div>
      </div>

      <div>
        <div className="mb-4 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-white">Available demonstrations</h2>
          <span className="text-xs text-slate-500">3 scenarios</span>
        </div>

        <div className="grid gap-4 xl:grid-cols-3">
          {demos.map((demo) => {
            const Icon = demo.icon

            return (
              <div
                key={demo.id}
                className="flex flex-col rounded-2xl border border-white/[0.07] bg-[#101a2b] p-5 transition-colors hover:border-white/[0.14]"
              >
                <div className="mb-5 flex items-center justify-between">
                  <div className={`rounded-xl bg-${demo.color}-400/10 p-3 text-${demo.color}-400`}>
                    <Icon size={21} />
                  </div>
                  <span className="rounded-full border border-white/[0.08] px-2.5 py-1 text-[10px] font-medium uppercase tracking-wider text-slate-400">
                    Local only
                  </span>
                </div>

                <h3 className="text-base font-semibold text-white">{demo.title}</h3>
                <p className="mt-2 min-h-[72px] text-xs leading-6 text-slate-400">
                  {demo.description}
                </p>

                <div className="mb-5 mt-4 flex items-center gap-2 text-xs text-slate-500">
                  <Wifi size={13} />
                  Target: <span className="font-mono text-slate-300">{demo.target}</span>
                </div>

                <button
                  onClick={() => handleStartDemo(demo.id)}
                  disabled={Boolean(isActive)}
                  className="mt-auto flex w-full items-center justify-center gap-2 rounded-xl bg-cyan-400 px-4 py-3 text-sm font-semibold text-[#07111f] transition hover:bg-cyan-300 disabled:cursor-not-allowed disabled:opacity-40"
                >
                  {starting && job === null ? (
                    <Loader2 size={16} className="animate-spin" />
                  ) : (
                    <Play size={16} fill="currentColor" />
                  )}
                  Run {demo.id.toUpperCase()} Demo
                </button>
              </div>
            )
          })}
        </div>
      </div>

      {error && (
        <div className="flex items-start gap-3 rounded-xl border border-rose-400/20 bg-rose-400/[0.06] p-4 text-sm text-rose-300">
          <AlertTriangle size={18} className="mt-0.5 shrink-0" />
          <p>{error}</p>
        </div>
      )}

      {job && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-lg font-semibold text-white">Execution results</h2>
              <p className="mt-1 text-xs text-slate-500">
                {selectedDemo?.title ?? 'Security demonstration'}
              </p>
            </div>
            <StatusBadge status={job.status} />
          </div>

          {(job.status === 'queued' || job.status === 'running') && (
            <div className="rounded-xl border border-cyan-400/20 bg-cyan-400/[0.04] p-4">
              <div className="flex items-center gap-3">
                <Loader2 className="animate-spin text-cyan-400" size={19} />
                <div>
                  <p className="text-sm font-medium text-white">
                    {job.status === 'queued' ? 'Waiting for execution...' : 'Pipeline executing...'}
                  </p>
                  <p className="mt-1 text-xs text-slate-400">
                    Red Team → Packet Capture → Blue Team → Purple Team
                  </p>
                </div>
              </div>
            </div>
          )}

          {job.status === 'failed' && (
            <div className="rounded-xl border border-rose-400/20 bg-rose-400/[0.05] p-4">
              <p className="text-sm font-medium text-rose-300">Demo execution failed</p>
              <p className="mt-2 text-xs text-slate-400">{job.error ?? 'An unexpected error occurred.'}</p>
            </div>
          )}

          {result && (
            <>
              <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
                <ResultMetric
                  label="Red Team attempts"
                  value={result.simulation.attempted_count}
                  icon={Play}
                />
                <ResultMetric
                  label="Packets captured"
                  value={result.capture.packets_captured}
                  icon={Radio}
                />
                <ResultMetric
                  label="Events processed"
                  value={result.blue_team.packets_processed}
                  icon={Database}
                />
                <ResultMetric
                  label="Alerts generated"
                  value={result.blue_team.alerts_created}
                  icon={Shield}
                />
              </div>

              <div className="grid gap-4 lg:grid-cols-3">
                <div className="rounded-2xl border border-white/[0.07] bg-[#101a2b] p-5">
                  <div className="mb-4 flex items-center gap-2 text-cyan-400">
                    <Play size={17} />
                    <h3 className="text-sm font-semibold text-white">Red Team</h3>
                  </div>
                  <div className="space-y-3 text-xs">
                    <div className="flex justify-between">
                      <span className="text-slate-400">Attempts</span>
                      <span className="text-white">{result.simulation.attempted_count}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">Successful sends</span>
                      <span className="text-emerald-400">{result.simulation.successful_send_count}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">Failed sends</span>
                      <span className="text-rose-400">{result.simulation.failed_send_count}</span>
                    </div>
                  </div>
                </div>

                <div className="rounded-2xl border border-white/[0.07] bg-[#101a2b] p-5">
                  <div className="mb-4 flex items-center gap-2 text-violet-400">
                    <ShieldCheck size={17} />
                    <h3 className="text-sm font-semibold text-white">Blue Team</h3>
                  </div>
                  <div className="space-y-3 text-xs">
                    <div className="flex justify-between">
                      <span className="text-slate-400">Packets processed</span>
                      <span className="text-white">{result.blue_team.packets_processed}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">Processing errors</span>
                      <span className="text-rose-400">{result.blue_team.packets_with_errors}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">Findings</span>
                      <span className="text-white">{result.blue_team.findings_created}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">Alerts</span>
                      <span className="text-emerald-400">{result.blue_team.alerts_created}</span>
                    </div>
                  </div>
                </div>

                <div className="rounded-2xl border border-white/[0.07] bg-[#101a2b] p-5">
                  <div className="mb-4 flex items-center gap-2 text-rose-400">
                    <SquareActivity size={17} />
                    <h3 className="text-sm font-semibold text-white">Purple Team</h3>
                  </div>
                  <div className="space-y-3 text-xs">
                    <div className="flex justify-between">
                      <span className="text-slate-400">Outcome</span>
                      <span className="font-medium text-emerald-400">{result.purple_team.outcome}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">Correlation</span>
                      <span className="text-white">{result.purple_team.correlation_status}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">Observation rate</span>
                      <span className="text-white">{(result.purple_team.observation_rate * 100).toFixed(1)}%</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">Detection rate</span>
                      <span className="text-white">{(result.purple_team.detection_rate * 100).toFixed(1)}%</span>
                    </div>
                  </div>
                </div>
              </div>

              <div className="rounded-xl border border-white/[0.07] bg-[#101a2b] p-4">
                <div className="flex flex-wrap items-center gap-3 text-xs text-slate-400">
                  <CheckCircle2 size={16} className="text-emerald-400" />
                  <span>Evaluation completed</span>
                  <span className="text-slate-600">•</span>
                  <span className="font-mono">ID: {result.purple_team.evaluation_id}</span>
                </div>
              </div>
            </>
          )}

          <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
            <Clock size={13} />
            Job ID: <span className="font-mono">{job.job_id}</span>
            <span className="text-slate-700">•</span>
            <CircleDot size={12} />
            {job.started_at ? `Started ${new Date(job.started_at).toLocaleTimeString()}` : 'Not started yet'}
          </div>
        </div>
      )}
    </div>
  )
}
