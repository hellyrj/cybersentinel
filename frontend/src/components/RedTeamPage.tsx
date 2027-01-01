import type { Simulation } from '../types/api'
import { Activity, CheckCircle2, Crosshair, Target, XCircle } from 'lucide-react'

function formatDate(value: string) {
  return new Date(value).toLocaleString()
}

function Metric({
  label,
  value,
  detail,
  icon: Icon,
}: {
  label: string
  value: string | number
  detail: string
  icon: typeof Activity
}) {
  return (
    <div className="rounded-xl border border-white/[0.07] bg-[#101a2b] p-5">
      <div className="flex items-center justify-between">
        <p className="text-xs text-slate-400">{label}</p>
        <Icon size={17} className="text-rose-400" />
      </div>
      <p className="mt-3 text-2xl font-semibold tabular-nums text-white">{value}</p>
      <p className="mt-1 text-[11px] text-slate-500">{detail}</p>
    </div>
  )
}

export default function RedTeamPage({
  simulations,
  loading,
  error,
}: {
  simulations: Simulation[]
  loading: boolean
  error: string | null
}) {
  const completed = simulations.filter(
    (item) => item.status.toLowerCase() === 'completed',
  ).length

  const attempted = simulations.reduce(
    (total, item) => total + item.statistics.attempted_count,
    0,
  )

  const successful = simulations.reduce(
    (total, item) => total + item.statistics.successful_send_count,
    0,
  )

  const failed = simulations.reduce(
    (total, item) => total + item.statistics.failed_send_count,
    0,
  )

  const latest = simulations[0]

  return (
    <div>
      <p className="mb-2 text-[10px] font-semibold tracking-[0.2em] text-rose-400">
        OFFENSIVE SECURITY
      </p>
      <div className="flex items-center gap-3">
        <Crosshair size={27} className="text-rose-400" />
        <h2 className="text-2xl font-semibold text-white">Red Team</h2>
      </div>
      <p className="mt-3 text-sm text-slate-400">
        Authorized attack simulations and generated network activity.
      </p>

      {error && (
        <div role="alert" className="mt-6 rounded-lg border border-rose-400/20 bg-rose-400/[0.06] p-4 text-xs text-rose-300">
          Could not load simulation records: {error}
        </div>
      )}

      <div className="mt-7 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Metric label="Simulations" value={loading ? '…' : simulations.length} detail="Recorded runs" icon={Crosshair} />
        <Metric label="Completed" value={loading ? '…' : completed} detail="Successfully finished" icon={CheckCircle2} />
        <Metric label="Attempts" value={loading ? '…' : attempted} detail="Total generated attempts" icon={Activity} />
        <Metric label="Failed sends" value={loading ? '…' : failed} detail={`${successful} successful sends`} icon={XCircle} />
      </div>

      {latest && !loading && (
        <section className="mt-6 rounded-xl border border-rose-400/15 bg-[#101a2b] p-5">
          <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
            <div>
              <p className="text-[10px] font-semibold tracking-[0.16em] text-rose-400">
                LATEST SIMULATION
              </p>
              <h3 className="mt-2 text-base font-semibold text-white">
                {latest.scenario_name}
              </h3>
              <p className="mt-1 text-xs text-slate-500">{latest.scenario_id}</p>
            </div>
            <span className="rounded-md bg-emerald-400/[0.08] px-3 py-1.5 text-[10px] text-emerald-300">
              {latest.status}
            </span>
          </div>

          <div className="grid gap-5 sm:grid-cols-2 xl:grid-cols-4">
            <div>
              <p className="text-[10px] text-slate-500">Target</p>
              <p className="mt-1 text-sm font-medium text-slate-200">
                {latest.target.ip}:{latest.target.port}
              </p>
            </div>
            <div>
              <p className="text-[10px] text-slate-500">Protocol</p>
              <p className="mt-1 text-sm font-medium text-slate-200">{latest.protocol}</p>
            </div>
            <div>
              <p className="text-[10px] text-slate-500">Attempts</p>
              <p className="mt-1 text-sm font-medium text-slate-200">
                {latest.statistics.attempted_count}
              </p>
            </div>
            <div>
              <p className="text-[10px] text-slate-500">Successful / Failed</p>
              <p className="mt-1 text-sm font-medium text-slate-200">
                {latest.statistics.successful_send_count} / {latest.statistics.failed_send_count}
              </p>
            </div>
          </div>

          <div className="mt-5 border-t border-white/[0.06] pt-4">
            <p className="text-xs leading-relaxed text-slate-400">{latest.description}</p>
            <p className="mt-3 text-[10px] text-slate-500">
              Started: {formatDate(latest.started_at)}
            </p>
            <p className="mt-1 text-[10px] text-slate-500">
              Simulation ID: <span className="break-all">{latest.simulation_id}</span>
            </p>
          </div>
        </section>
      )}

      <section className="mt-6 rounded-xl border border-white/[0.07] bg-[#101a2b] p-5">
        <div className="mb-5 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-200">Simulation History</h3>
            <p className="mt-1 text-xs text-slate-500">Recorded Red Team execution manifests</p>
          </div>
          <span className="text-[10px] text-slate-500">
            {loading ? 'Loading…' : `${simulations.length} records`}
          </span>
        </div>

        {loading ? (
          <p className="py-8 text-center text-xs text-slate-500">Loading simulations…</p>
        ) : simulations.length === 0 ? (
          <p className="py-8 text-center text-xs text-slate-500">No simulation records found.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[700px] text-left text-xs">
              <thead className="text-[10px] uppercase tracking-wider text-slate-500">
                <tr className="border-b border-white/[0.07]">
                  <th className="pb-3 pr-4 font-medium">Scenario</th>
                  <th className="pb-3 pr-4 font-medium">Target</th>
                  <th className="pb-3 pr-4 font-medium">Protocol</th>
                  <th className="pb-3 pr-4 font-medium">Attempts</th>
                  <th className="pb-3 pr-4 font-medium">Sent</th>
                  <th className="pb-3 pr-4 font-medium">Failed</th>
                  <th className="pb-3 font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.05]">
                {simulations.map((simulation) => (
                  <tr key={simulation.simulation_id} className="text-slate-300">
                    <td className="py-4 pr-4">
                      <p className="font-medium text-slate-200">{simulation.scenario_name}</p>
                      <p className="mt-1 text-[10px] text-slate-500">{simulation.scenario_id}</p>
                    </td>
                    <td className="py-4 pr-4 font-mono">
                      {simulation.target.ip}:{simulation.target.port}
                    </td>
                    <td className="py-4 pr-4">{simulation.protocol}</td>
                    <td className="py-4 pr-4 tabular-nums">{simulation.statistics.attempted_count}</td>
                    <td className="py-4 pr-4 tabular-nums text-cyan-300">{simulation.statistics.successful_send_count}</td>
                    <td className="py-4 pr-4 tabular-nums text-rose-300">{simulation.statistics.failed_send_count}</td>
                    <td className="py-4">
                      <span className="rounded bg-emerald-400/[0.08] px-2 py-1 text-[10px] text-emerald-300">
                        {simulation.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <div className="mt-4 flex items-center gap-2 text-[10px] text-slate-500">
        <Target size={13} />
        Simulations are limited to configured, authorized lab targets.
      </div>
    </div>
  )
}
