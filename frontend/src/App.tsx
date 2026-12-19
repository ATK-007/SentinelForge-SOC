import { BrowserRouter as Router, Routes, Route } from "react-router-dom";
import SOCCommandCenter from "./components/dashboard/SOCCommandCenter";
import DashboardPage from "./pages/Dashboard";
import SecurityEventExplorer from "./pages/SecurityEvents";
import AlertManagement from "./pages/Alerts";
import IncidentManagement from "./pages/Incidents";
import IncidentInvestigation from "./pages/InvestigationTimeline";
import EndpointMonitoring from "./pages/EndpointMonitoring";
import NetworkMonitoring from "./pages/NetworkMonitoring";
import ThreatIntelligence from "./pages/ThreatIntelligence";
import DetectionRuleManagement from "./pages/DetectionRules";
import MITRECoverage from "./pages/MitreCoverage";
import ThreatHuntingWorkspace from "./pages/ThreatHunting";
import SOARPlaybookManagement from "./pages/SOARPlaybooks";
import ResponseApprovalCenter from "./pages/ResponseApprovals";
import AICopilot from "./pages/AICopilot";
import VulnerabilityMonitoring from "./pages/VulnerabilityMonitoring";
import SLAEscalationManagement from "./pages/SLAEscalation";
import ReportsAnalytics from "./pages/ReportsAnalytics";
import ConnectorConfiguration from "./pages/ConnectorConfig";
import UserManagement from "./pages/UserManagement";
import LoginPage from "./pages/Login";

function App() {
  return (
    <Router>
      <div className="min-h-screen bg-gray-50">
        <nav className="bg-white border-b border-gray-200 px-6 py-4 flex items-center justify-between">
          <div className="flex items-center gap-4">
            <div className="flex items-center gap-2">
              <div className="w-8 h-8 rounded bg-blue-600 flex items-center justify-center text-white font-bold text-sm">
                SF
              </div>
              <span className="font-bold text-xl tracking-tight text-gray-800">SentinelForge</span>
            </div>
          </div>
          <nav className="flex items-center gap-6 text-sm font-medium text-gray-600">
            <a href="/" className={window.location.pathname === "/" ? "text-blue-600 font-bold" : "text-gray-500 hover:text-gray-800"}>Dashboard</a>
            <a href="/alerts" className={window.location.pathname === "/alerts" ? "text-blue-600 font-bold" : "text-gray-500 hover:text-gray-800"}>Alerts</a>
            <a href="/incidents" className={window.location.pathname === "/incidents" ? "text-blue-600 font-bold" : "text-gray-500 hover:text-gray-800"}>Incidents</a>
            <a href="/threat-hunting" className={window.location.pathname === "/threat-hunting" ? "text-blue-600 font-bold" : "text-gray-500 hover:text-gray-800"}>Threat Hunting</a>
            <a href="/ai-copilot" className={window.location.pathname === "/ai-copilot" ? "text-blue-600 font-bold" : "text-gray-500 hover:text-gray-800"}>AI Copilot</a>
            <a href="/connectors" className={window.location.pathname === "/connectors" ? "text-blue-600 font-bold" : "text-gray-500 hover:text-gray-800"}>Connectors</a>
          </nav>
          <div className="flex items-center gap-4">
            <span className="text-sm text-gray-600">Admin</span>
            <button className="px-4 py-2 bg-red-600 text-white rounded-md hover:bg-red-700 text-sm">Logout</button>
          </div>
        </nav>
        <Routes>
          <Route path="/" element={<SOCCommandCenter />} />
          <Route path="/dashboard" element={<DashboardPage />} />
          <Route path="/alerts" element={<AlertManagement />} />
          <Route path="/security-events" element={<SecurityEventExplorer />} />
          <Route path="/incidents" element={<IncidentManagement />} />
          <Route path="/incident-investigation" element={<IncidentInvestigation />} />
          <Route path="/endpoint-monitoring" element={<EndpointMonitoring />} />
          <Route path="/network-monitoring" element={<NetworkMonitoring />} />
          <Route path="/threat-intelligence" element={<ThreatIntelligence />} />
          <Route path="/detection-rules" element={<DetectionRuleManagement />} />
          <Route path="/mitre-coverage" element={<MITRECoverage />} />
          <Route path="/threat-hunting" element={<ThreatHuntingWorkspace />} />
          <Route path="/soar-playbooks" element={<SOARPlaybookManagement />} />
          <Route path="/response-approval" element={<ResponseApprovalCenter />} />
          <Route path="/ai-copilot" element={<AICopilot />} />
          <Route path="/vulnerability-monitoring" element={<VulnerabilityMonitoring />} />
          <Route path="/sla-escalation" element={<SLAEscalationManagement />} />
          <Route path="/reports-analytics" element={<ReportsAnalytics />} />
          <Route path="/connector-config" element={<ConnectorConfiguration />} />
          <Route path="/user-management" element={<UserManagement />} />
          <Route path="/login" element={<LoginPage />} />
        </Routes>
      </div>
    </Router>
  );
}

export default App;