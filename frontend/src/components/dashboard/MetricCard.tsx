
interface MetricCardProps {
  title: string;
  value: string | number;
  trend?: string;
  trendDirection?: "up" | "down" | "neutral";
  color?: "blue" | "green" | "yellow" | "red" | "purple";
  subtitle?: string;
}

const colorMap: Record<string, string> = {
  blue: "text-blue-600 bg-blue-50 border-blue-200",
  green: "text-green-600 bg-green-50 border-green-200",
  yellow: "text-yellow-600 bg-yellow-50 border-yellow-200",
  red: "text-red-600 bg-red-50 border-red-200",
  purple: "text-purple-600 bg-purple-50 border-purple-200",
};

export default function MetricCard({
  title,
  value,
  trend,
  trendDirection = "neutral",
  color = "blue",
  subtitle,
}: MetricCardProps) {
  const trendIcon = trendDirection === "up" ? "↑" : trendDirection === "down" ? "↓" : "→";
  const trendColor = trendDirection === "up" ? "text-green-600" : trendDirection === "down" ? "text-red-600" : "text-gray-500";

  return (
    <div className="bg-white border border-gray-200 rounded-lg p-6">
      <div className="flex items-center justify-between">
        <div>
          <p className="text-sm font-medium text-gray-600">{title}</p>
          {subtitle && <p className="text-xs text-gray-500 mt-1">{subtitle}</p>}
          <h2 className={`text-3xl font-bold ${colorMap[color]} mt-2`}>{value}</h2>
        </div>
        <div className="w-10 h-10 rounded-lg bg-gray-100 flex items-center justify-center">
          <span className="text-gray-500 text-sm">{trendIcon}</span>
        </div>
      </div>
      {trend && (
        <div className="mt-3 flex items-center text-xs">
          <span className={`${trendColor} font-medium mr-1`}>{trendIcon}</span>
          <span className="text-gray-500">{trend}</span>
        </div>
      )}
    </div>
  );
}