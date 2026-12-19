import { useState, useEffect } from "react";
import { api, Alert } from "../../services/api";

interface AlertListProps {
  limit?: number;
}

export default function AlertList({ limit = 5 }: AlertListProps) {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api.get("/api/v1/alerts", { params: { page_size: limit } })
      .then((res) => setAlerts(res.data.items))
      .catch(() => setAlerts([]))
      .finally(() => setLoading(false));
  }, [limit]);

  if (loading) return <div className="h-32 flex items-center justify-center text-gray-400">Loading...</div>;

  return (
    <div className="bg-white border border-gray-200 rounded-lg p-6">
      <div className="flex items-center justify-between mb-4">
        <h3 className="text-lg font-bold text-gray-800">Active Alerts</h3>
        <a href="/alerts" className="text-sm font-medium text-blue-600 hover:text-blue-800">
          View all
        </a>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-xs text-gray-500 border-b border-gray-100">
              <th className="px-3 py-2">Alert ID</th>
              <th className="px-3 py-2">Severity</th>
              <th className="px-3 py-2">Title</th>
              <th className="px-3 py-2">Status</th>
            </tr>
          </thead>
          <tbody>
            {alerts.slice(0, limit).map((alert) => (
              <tr key={alert.alert_id} className="border-b border-gray-50 hover:bg-gray-50">
                <td className="px-3 py-2 font-mono text-xs text-gray-600">{alert.alert_id}</td>
                <td className="px-3 py-2">
                  <span className={`px-2 py-1 rounded text-xs font-bold ${
                    alert.severity === "critical" ? "bg-red-100 text-red-600" :
                    alert.severity === "high" ? "bg-orange-100 text-orange-600" :
                    alert.severity === "medium" ? "bg-yellow-100 text-yellow-600" :
                    "bg-gray-100 text-gray-600"
                  }`}>
                    {alert.severity.toUpperCase()}
                  </span>
                </td>
                <td className="px-3 py-2 font-medium text-gray-800">{alert.title}</td>
                <td className="px-3 py-2">
                  <span className={`px-2 py-1 rounded text-xs font-bold ${
                    alert.status === "new" ? "bg-blue-100 text-blue-600" :
                    alert.status === "assigned" ? "bg-purple-100 text-purple-600" :
                    alert.status === "under investigation" ? "bg-orange-100 text-orange-600" :
                    "bg-green-100 text-green-600"
                  }`}>
                    {alert.status.replace(/_/g, " ").toUpperCase()}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}