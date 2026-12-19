import { BrowserRouter as Router, Routes, Route } from "react-router-dom";
import SOCCommandCenter from "./components/dashboard/SOCCommandCenter";
import AlertList from "./components/dashboard/AlertList";

function App() {
  return (
    <Router>
      <div className="min-h-screen bg-gray-50">
        <Routes>
          <Route path="/" element={<SOCCommandCenter />} />
          <Route path="/alerts" element={<AlertList limit={50} />} />
          <Route path="/dashboard" element={<SOCCommandCenter />} />
          <Route path="/incidents" element={<div className="p-6 text-gray-800">Incident Management Page</div>} />
        </Routes>
      </div>
    </Router>
  );
}

export default App;