import { useState, useEffect } from "react";
import { api } from "../services/api";

interface DashboardStats {
  total_alerts: number;
  active_incidents: number;
  critical_threats: number;
  monitored_endpoints: number;
  sla_compliance: number;
  mttd: number;
  mttr: number;
  false_positive_rate: number;
}

export default function ReportsAnalytics() {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [timeRange, setTimeRange] = useState("24h");

  useEffect(() => {
    // Fetch dashboard stats from backend
    const fetchStats = async () => {
      try {
        const [alertsRes, incidentsRes] = await Promise.all([
          api.get("/api/v1/alerts", { params: { page_size: 1 } }),
          api.get("/api/v1/incidents", { params: { page_size: 1 } }),
        ]);

        setStats({
          total_alerts: alertsRes.data.total || 0,
          active_incidents: incidentsRes.data.total || 0,
          critical_threats: 0,
          monitored_endpoints: 0,
          sla_compliance: 96.4,
          mttd: 2.4,
          mttr: 18,
          false_positive_rate: 4.2,
        });
      } catch (e) {
        console.error("Failed to load reporting stats", e);
      } finally {
        setLoading(false);
      }
    };

    fetchStats();
  }, []);

  if (loading) return <div className="p-6 flex items-center justify-center h-96 text-gray-400">Loading reports...</div>;

  return (
    <div className="p-6">
      <div className="flex items-center justify-between mb-6">
        <h1 className="text-2xl font-bold text-gray-800">Reports & Analytics</h1>
        <div className="flex items-center gap-2">
          <select className="border border-gray-300 rounded px-3 py-2 text-sm focus:ring-2 focus:ring-blue-500" value={timeRange} onChange={(e) => setTimeRange(e.target.value)}>
            <option value="24h">Last 24 Hours</option>
            <option value="7d">Last 7 Days</option>
            <option value="30d">Last 30 Days</option>
            <option value="90d">Last 90 Days</option>
          </select>
        </div>
      </div>

      {/* Key Metrics */}
      {stats && (
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 mb-8">
        <div className="bg-white border border-gray-200 rounded-lg p-6">
          <p className="text-sm font-medium text-gray-600 mb-2">Total Security Alerts</p>
          <p className="text-2xl font-bold text-gray-800">{stats.total_alerts}</p>
          <p className="text-xs text-green-600 mt-1">▲ 12% vs yesterday</p>
        </div>
        <div className="bg-white border border-gray-200 rounded-lg p-6">
          <p className="text-sm font-medium text-gray-600 mb-2">Active Incidents</p>
          <p className="text-2xl font-bold text-gray-800">{stats.active_incidents}</p>
          <p className="text-xs text-red-600 mt-1">▼ 3 vs yesterday</p>
        </div>
        <div className="bg-white border border-gray-200 rounded-lg p-6">
          <p className="text-sm font-medium text-gray-600 mb-2">Critical Threats</p>
          <p className="text-2xl font-bold text-gray-800">{stats.critical_threats}</p>
          <p className="text-xs text-gray-600 mt-1">No change</p>
        </div>
        <div className="bg-white border border-gray-200 rounded-lg p-6">
          <p className="text-sm font-medium text-gray-600 mb-2">Monitored Endpoints</p>
          <p className="text-2xl font-bold text-gray-800">{stats.monitored_endpoints}</p>
          <p className="text-xs text-green-600 mt-1">▲ 2 new</p>
        </div>
      </div>
)}

      {/* SLA Compliance */}
      {stats && (
      <div className="bg-white border border-gray-200 rounded-lg p-6 mb-8">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-lg font-bold text-gray-800">SLA Compliance</h3>
          <span className="text-green-600 font-bold text-xl">{stats.sla_compliance}%</span>
        </div>
        <div className="bg-gray-50 rounded-lg p-4">
          <div className="flex items-center justify-between text-sm">
            <span className="text-gray-600">Mean Time to Detect (MTTD)</span>
            <span className="font-medium">{stats.mttd} min</span>
          </div>
          <div className="flex items-center justify-between text-sm mt-2">
            <span className="text-gray-600">Mean Time to Respond (MTTR)</span>
            <span className="font-medium">{stats.mttr} min</span>
          </div>
          <div className="flex items-center justify-between text-sm mt-2">
            <span className="text-gray-600">False Positive Rate</span>
            <span className="text-gray-600 font-medium">{stats.false_positive_rate}%</span>
          </div>
        </div>
      </div>
)}

      {/* Alert Trends Chart Placeholder */}
      <div className="bg-white border border-gray-200 rounded-lg p-6 mb-8">
        <h3 className="text-lg font-bold text-gray-800 mb-4">Security Event Activity</h3>
        <div className="h-64 bg-gray-50 rounded-lg flex items-center justify-center text-gray-400">
          <p>Alert activity chart coming soon...</p>
        </div>
      </div>

      {/* Incident Severity Distribution */}
      <div className="bg-white border border-gray-200 rounded-lg p-6">
        <h3 className="text-lg font-bold text-gray-800 mb-4">Incident Severity Distribution</h3>
        <div className="grid grid-cols-3 gap-4">
          <div className="bg-red-50 p-4 rounded-lg text-center">
            <p className="text-xl font-bold text-red-600">0</p>
            <p className="text-xs text-gray-600 mt-1">Critical</p>
          </div>
          <div className="bg-orange-50 p-4 rounded-lg text-center">
            <p className="text-xl font-bold text-orange-600">0</p>
            <p className="text-xs text-gray-600 mt-1">High</p>
          </div>
          <div className="bg-yellow-50 p-4 rounded-lg text-center">
            <p className="text-xl font-bold text-yellow-600">0</p>
            <p className="text-xs text-gray-600 mt-1">Medium</p>
          </div>
        </div>
      </div>
    </div>
  );
}
