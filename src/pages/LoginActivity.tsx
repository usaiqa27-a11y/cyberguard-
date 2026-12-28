import React, { useState, useEffect, useMemo } from 'react';
import { apiClient } from '../api/client';
import { LoginEvent } from '../api/endpoints';
import { DataTable, Column } from '../components/common/DataTable';
import { useToast } from '../context/ToastContext';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  Legend,
} from 'recharts';
import {
  ShieldAlert,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Search,
  Filter,
  Shield,
  Clock,
  MapPin,
  Laptop,
} from 'lucide-react';

export const LoginActivity: React.FC = () => {
  const { showToast } = useToast();
  const [events, setEvents] = useState<LoginEvent[]>([]);
  const [statusFilter, setStatusFilter] = useState<'ALL' | 'SUCCESS' | 'FAILED' | 'BLOCKED'>('ALL');
  const [onlySuspicious, setOnlySuspicious] = useState(false);
  const [isLoading, setIsLoading] = useState(true);

  const fetchEvents = async () => {
    setIsLoading(true);
    try {
      const data = await apiClient.anomaly.getEvents();
      setEvents(data);
    } catch (err) {
      console.error('Failed to load anomaly events', err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchEvents();
  }, []);

  const handleRevokeSession = async (event: LoginEvent) => {
    try {
      await apiClient.anomaly.revokeEvent(event.id);
      setEvents(prev =>
        prev.map(e =>
          e.id === event.id
            ? {
                ...e,
                status: 'BLOCKED',
                isSuspicious: true,
                anomalyReason: e.anomalyReason || 'Manually revoked by authenticated user.',
              }
            : e
        )
      );
      showToast(`Session for ${event.ipAddress} (${event.device}) blocked.`, 'success');
    } catch (err: any) {
      showToast(err?.message || 'Failed to revoke session.', 'error');
    }
  };

  const filteredEvents = useMemo(() => {
    return events.filter(e => {
      if (statusFilter !== 'ALL' && e.status !== statusFilter) return false;
      if (onlySuspicious && !e.isSuspicious) return false;
      return true;
    });
  }, [events, statusFilter, onlySuspicious]);

  // Dynamically aggregate timeline chart data from fetched events
  const chartData = useMemo(() => {
    const grouped = new Map<string, { day: string; normal: number; suspicious: number; sortKey: string }>();
    for (const evt of events) {
      const dt = new Date(evt.timestamp);
      if (Number.isNaN(dt.getTime())) continue;
      const sortKey = dt.toISOString().slice(0, 10);
      const dayLabel = dt.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
      const bucket = grouped.get(sortKey) || { day: dayLabel, normal: 0, suspicious: 0, sortKey };
      if (evt.isSuspicious) bucket.suspicious += 1;
      else bucket.normal += 1;
      grouped.set(sortKey, bucket);
    }
    return Array.from(grouped.values()).sort((a, b) => a.sortKey.localeCompare(b.sortKey));
  }, [events]);

  const columns: Column<LoginEvent>[] = [
    {
      key: 'timestamp',
      header: 'Timestamp',
      sortable: true,
      render: row => (
        <div className="flex items-center gap-1.5 font-mono text-[11px]">
          <Clock className="w-3.5 h-3.5 text-slate-400" />
          <span>{new Date(row.timestamp).toLocaleString()}</span>
        </div>
      ),
    },
    {
      key: 'ipAddress',
      header: 'IP & Geolocation',
      sortable: true,
      render: row => (
        <div>
          <span className="font-mono font-semibold text-slate-800 dark:text-slate-200 block">
            {row.ipAddress}
          </span>
          <span className="text-[11px] text-slate-500 dark:text-slate-400 flex items-center gap-1">
            <MapPin className="w-3 h-3 text-cyan-500" />
            {row.location}
          </span>
        </div>
      ),
    },
    {
      key: 'device',
      header: 'Client & User Agent',
      render: row => (
        <div>
          <span className="font-medium text-slate-800 dark:text-slate-200 flex items-center gap-1">
            <Laptop className="w-3 h-3 text-slate-400" />
            {row.device}
          </span>
          <span className="text-[10px] text-slate-400 block truncate max-w-[200px]" title={row.browser}>
            {row.browser}
          </span>
        </div>
      ),
    },
    {
      key: 'status',
      header: 'Status',
      sortable: true,
      render: row => {
        let style = 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30';
        let icon = <CheckCircle2 className="w-3 h-3" />;
        if (row.status === 'FAILED') {
          style = 'bg-amber-500/10 text-amber-400 border-amber-500/30';
          icon = <AlertTriangle className="w-3 h-3" />;
        } else if (row.status === 'BLOCKED') {
          style = 'bg-rose-500/10 text-rose-400 border-rose-500/30';
          icon = <XCircle className="w-3 h-3" />;
        }
        return (
          <span className={`inline-flex items-center gap-1 text-[10px] uppercase font-bold tracking-wider px-2 py-0.5 rounded-full border ${style}`}>
            {icon}
            {row.status}
          </span>
        );
      },
    },
    {
      key: 'anomalyScore',
      header: 'Anomaly Risk',
      sortable: true,
      render: row => (
        <div>
          <div className="flex items-center gap-2">
            <span
              className={`font-mono font-bold text-xs ${
                row.anomalyScore > 75
                  ? 'text-rose-500'
                  : row.anomalyScore > 40
                  ? 'text-amber-500'
                  : 'text-emerald-500'
              }`}
            >
              {row.anomalyScore}/100
            </span>
            {row.isSuspicious && (
              <span className="text-[10px] uppercase font-bold px-1.5 py-0.2 rounded bg-rose-500/10 text-rose-400 border border-rose-500/30">
                Outlier
              </span>
            )}
          </div>
          {row.anomalyReason && (
            <p className="text-[10px] text-rose-400 line-clamp-1 max-w-[220px] mt-0.5" title={row.anomalyReason}>
              {row.anomalyReason}
            </p>
          )}
        </div>
      ),
    },
    {
      key: 'actions',
      header: 'Actions',
      render: row => (
        <button
          onClick={() => handleRevokeSession(row)}
          className="text-[11px] font-semibold text-rose-500 hover:text-rose-600 dark:hover:text-rose-400 transition-colors"
        >
          Revoke Session
        </button>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <div className="flex items-center gap-2.5 mb-1">
          <div className="p-2 rounded-lg bg-cyan-500/10 text-cyan-500 border border-cyan-500/20">
            <ShieldAlert className="w-5 h-5" />
          </div>
          <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Login Telemetry & Anomaly Detection
          </h1>
        </div>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Unsupervised isolation forest and travel velocity algorithms detecting credential stuffing and account hijacking.
        </p>
      </div>

      {/* Timeline Chart */}
      <div className="bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-5 shadow-sm">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-1">
          5-Day Access Velocity & Anomaly Volume
        </h3>
        <p className="text-xs text-slate-500 dark:text-slate-400 mb-3">
          Ratio of nominal authentications to flagged outlier events.
        </p>

        <div className="h-52 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={chartData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.3} />
              <XAxis dataKey="day" tick={{ fontSize: 10, fill: '#94a3b8' }} />
              <YAxis tick={{ fontSize: 10, fill: '#94a3b8' }} />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#0f172a',
                  borderColor: '#1e293b',
                  borderRadius: '8px',
                  fontSize: '11px',
                  color: '#f8fafc',
                }}
              />
              <Legend wrapperStyle={{ fontSize: '11px' }} />
              <Bar dataKey="normal" name="Nominal Logins" fill="#06b6d4" radius={[4, 4, 0, 0]} />
              <Bar dataKey="suspicious" name="Suspicious Outliers" fill="#f43f5e" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Filter Strip */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-4 shadow-sm">
        <div className="flex items-center gap-2 flex-wrap">
          <span className="text-xs font-semibold text-slate-500 dark:text-slate-400 flex items-center gap-1.5 mr-1">
            <Filter className="w-3.5 h-3.5" /> Filter Status:
          </span>
          {(['ALL', 'SUCCESS', 'FAILED', 'BLOCKED'] as const).map(st => (
            <button
              key={st}
              onClick={() => setStatusFilter(st)}
              className={`px-2.5 py-1 text-xs font-semibold rounded-md border transition-colors ${
                statusFilter === st
                  ? 'bg-cyan-500 text-white border-cyan-500'
                  : 'border-slate-200 dark:border-dark-border text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-dark-card'
              }`}
            >
              {st}
            </button>
          ))}
        </div>

        <label className="flex items-center gap-2 cursor-pointer text-xs font-semibold text-slate-700 dark:text-slate-300">
          <input
            type="checkbox"
            checked={onlySuspicious}
            onChange={e => setOnlySuspicious(e.target.checked)}
            className="w-4 h-4 rounded text-cyan-500 accent-cyan-500"
          />
          <span>Show Suspicious Only</span>
        </label>
      </div>

      {/* Events Data Table */}
      <div className="bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-5 shadow-sm">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
          Session Authentication Log
        </h3>
        <DataTable
          data={filteredEvents}
          columns={columns}
          searchKey={row => `${row.ipAddress} ${row.location} ${row.device}`}
          searchPlaceholder="Filter by IP, location, or device..."
          pageSize={6}
        />
      </div>
    </div>
  );
};
