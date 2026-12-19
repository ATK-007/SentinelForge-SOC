import { useState, useEffect } from "react";
import { api, DashboardStats } from "../../services/api";
import MetricCard from "./MetricCard";
import AlertList from "./AlertList";

export default function SOCCommandCenter() {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    // Fetch dashboard stats from backend
    const fetchStats = async () => {
      try {
        // In a real implementation, this would call a dashboard stats endpoint
        // For now, aggregate from existing endpoints
        const [alertsRes, incidentsRes] = await Promise.all([
          api.get("/api/v1/alerts", { params: { page_size: 1 } }),
          api.get("/api/v1/incidents", { params: { page_size: 1 } }),
        ]);

        setStats({
          total_alerts: alertsRes.data.total || 0,
          active_incidents: incidentsRes.data.total || 0,
          critical_threats: 0,
          monitored_endpoints: 0,
          connector_health: {
            total: 0,
            healthy: 0,
            simulated: 0,
            disconnected: 0,
          },
          alert_trends: [],
          incident_severity_distribution: { critical: 0, high: 0, medium: 0, low: 0 },
          threat_categories: [],
          sla_compliance: 0,
          mttd: 0,
          mttr: 0,
          false_positive_rate: 0,
          recent_investigation_activity: [],
        });
      } catch (e) {
        console.error("Failed to load dashboard stats", e);
      } finally {
        setLoading(false);
      }
    };

    fetchStats();
  }, []);

  if (loading) return <div className="flex items-center justify-center h-64 text-gray-400">Loading SOC dashboard...</div>;

  if (!stats) return null;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-800">SOC Command Center</h1>
          <p className="text-sm text-gray-500">Real-time security monitoring and incident management</p>
        </div>
        <div className="flex items-center gap-4">
          <button className="px-4 py-2 bg-blue-600 text-white rounded-md hover:bg-blue-700 text-sm font-medium">
            Refresh Data
          </button>
          <button className="px-4 py-2 bg-white border border-gray-200 rounded-md hover:bg-gray-50 text-sm font-medium text-gray-700">
            Export Report
          </button>
        </div>
      </div>

      {/* Key Metrics */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          title="Security Alerts"
          value={stats.total_alerts}
          trend="+12% vs yesterday"
          trendDirection="up"
          color="red"
        />
        <MetricCard
          title="Active Incidents"
          value={stats.active_incidents}
          trend="-3 vs yesterday"
          trendDirection="down"
          color="red"
        />
        <MetricCard
          title="Critical Threats"
          value={stats.critical_threats}
          trend="0 vs yesterday"
          trendDirection="neutral"
          color="red"
        />
        <MetricCard
          title="Monitored Endpoints"
          value={stats.monitored_endpoints}
          trend="+2 new"
          trendDirection="up"
          color="blue"
        />
        <MetricCard
          title="SLA Compliance"
          value={`${stats.sla_compliance}%`}
          trend="+1.2% vs yesterday"
          trendDirection="up"
          color="green"
        />
        <MetricCard
          title="MTTD"
          value={`${stats.mttd} min`}
          trend="-0.5 min"
          trendDirection="down"
          color="green"
        />
        <MetricCard
          title="MTTR"
          value={`${stats.mttr} min`}
          trend="+2 min"
          trendDirection="up"
          color="yellow"
        />
        <MetricCard
          title="False Positives"
          value={`${stats.false_positive_rate}%`}
          trend="-0.8% vs yesterday"
          trendDirection="down"
          color="green"
        />
      </div>

      {/* Alert List */}
      <div className="bg-white border border-gray-200 rounded-lg">
        <AlertList limit={5} />
      </div>
    </div>
  );
}