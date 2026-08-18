import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider, useAuth } from "@/store/auth";
import { WebSocketProvider } from "@/hooks/useWebSocket";
import Layout from "@/components/Layout";
import { Loading } from "@/components/ui";

import Login from "@/pages/Login";
import Gateway from "@/pages/Gateway";
import Overview from "@/pages/Overview";
import Scanner from "@/pages/Scanner";
import ScanResult from "@/pages/ScanResult";
import NetworkMap from "@/pages/NetworkMap";
import Devices from "@/pages/Devices";
import DeviceDetails from "@/pages/DeviceDetails";
import Traffic from "@/pages/Traffic";
import Threats from "@/pages/Threats";
import Incidents from "@/pages/Incidents";
import IncidentDetails from "@/pages/IncidentDetails";
import Investigation from "@/pages/Investigation";
import Timeline from "@/pages/Timeline";
import Alerts from "@/pages/Alerts";
import Reports from "@/pages/Reports";
import Analytics from "@/pages/Analytics";
import Settings from "@/pages/Settings";
import ToolConfig from "@/pages/ToolConfig";

function Protected() {
  const { user, loading } = useAuth();
  if (loading) return <Loading label="Restoring session…" />;
  if (!user) return <Navigate to="/login" replace />;
  return (
    <WebSocketProvider>
      <Layout />
    </WebSocketProvider>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <Routes>
          <Route path="/login" element={<Login />} />
          {/* The interstitial is deliberately outside the authenticated shell:
              it must render for anyone who clicks a wrapped link. */}
          <Route path="/gateway" element={<Gateway />} />
          <Route element={<Protected />}>
            <Route index element={<Overview />} />
            <Route path="scanner" element={<Scanner />} />
            <Route path="scans/:scanId" element={<ScanResult />} />
            <Route path="network" element={<NetworkMap />} />
            <Route path="devices" element={<Devices />} />
            <Route path="devices/:deviceId" element={<DeviceDetails />} />
            <Route path="traffic" element={<Traffic />} />
            <Route path="threats" element={<Threats />} />
            <Route path="incidents" element={<Incidents />} />
            <Route path="incidents/:incidentId" element={<IncidentDetails />} />
            <Route path="investigate" element={<Investigation />} />
            <Route path="timeline" element={<Timeline />} />
            <Route path="alerts" element={<Alerts />} />
            <Route path="reports" element={<Reports />} />
            <Route path="analytics" element={<Analytics />} />
            <Route path="settings" element={<Settings />} />
            <Route path="tools" element={<ToolConfig />} />
          </Route>
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </AuthProvider>
    </BrowserRouter>
  );
}
