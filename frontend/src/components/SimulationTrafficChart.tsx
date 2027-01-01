import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { Activity, Radio } from 'lucide-react'
import type { Simulation } from '../types/api'

interface SimulationTrafficChartProps {
  simulationRecords: Simulation[]
  simulationsLoading: boolean
  simulationsError: string | null
}

export default function SimulationTrafficChart({
  simulationRecords,
  simulationsLoading,
  simulationsError,
}: SimulationTrafficChartProps) {
  return (
    <section className="rounded-xl border border-white/[0.07] bg-[#101a2b] p-5">
      <div className="mb-5 flex items-center justify-between">
        <div>
          <h3 className="text-sm font-semibold text-slate-200">
            Simulation Traffic Outcomes
          </h3>
          <p className="mt-1 text-xs text-slate-500">
            Successful and failed sends per recorded simulation
          </p>
        </div>
        <Activity size={18} className="text-cyan-400" />
      </div>

      {simulationsLoading ? (
        <div className="flex min-h-60 items-center justify-center text-xs text-slate-500">
          Loading simulation records…
        </div>
      ) : simulationsError ? (
        <div
          role="alert"
          className="flex min-h-60 items-center justify-center text-center text-xs text-rose-300"
        >
          Could not load simulation chart: {simulationsError}
        </div>
      ) : simulationRecords.length === 0 ? (
        <div className="flex min-h-60 flex-col items-center justify-center text-center">
          <Radio size={25} className="mb-3 text-slate-600" />
          <p className="text-sm text-slate-400">
            No simulation records available
          </p>
        </div>
      ) : (
        <ResponsiveContainer width="100%" height={260}>
          <BarChart
            data={[...simulationRecords].reverse().map((simulation) => ({
              label: `${simulation.scenario_id} · ${new Date(simulation.started_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`,
              successful: simulation.statistics.successful_send_count,
              failed: simulation.statistics.failed_send_count,
            }))}
            margin={{ top: 8, right: 8, left: -20, bottom: 4 }}
          >
            <CartesianGrid stroke="#ffffff12" vertical={false} />
            <XAxis
              dataKey="label"
              tick={{ fill: '#94a3b8', fontSize: 10 }}
              axisLine={false}
              tickLine={false}
            />
            <YAxis
              allowDecimals={false}
              tick={{ fill: '#64748b', fontSize: 10 }}
              axisLine={false}
              tickLine={false}
            />
            <Tooltip
              contentStyle={{
                backgroundColor: '#101a2b',
                border: '1px solid #334155',
                borderRadius: '8px',
                fontSize: '12px',
              }}
            />
            <Legend wrapperStyle={{ fontSize: '11px' }} />
            <Bar
              dataKey="successful"
              name="Successful sends"
              stackId="outcomes"
              fill="#22d3ee"
              radius={[0, 0, 0, 0]}
            />
            <Bar
              dataKey="failed"
              name="Failed sends"
              stackId="outcomes"
              fill="#fb7185"
              radius={[4, 4, 0, 0]}
            />
          </BarChart>
        </ResponsiveContainer>
      )}
    </section>
  )
}
