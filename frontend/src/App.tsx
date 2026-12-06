import { HashRouter, Navigate, Route, Routes } from 'react-router-dom'
import type { ReactNode } from 'react'
import Layout from './components/Layout'
import { TermsGate, TermsPage } from './components/Terms'
import { Spinner } from './components/ui'
import { AppProvider, useApp } from './context/AppContext'
import { CurrentScanProvider } from './context/ScanContext'
import Assets from './pages/Assets'
import Certificates from './pages/Certificates'
import Changes from './pages/Changes'
import Findings from './pages/Findings'
import Home from './pages/Home'
import Login from './pages/Login'
import Lookalikes from './pages/Lookalikes'
import Overview from './pages/Overview'
import ScanShell from './pages/ScanShell'
import Services from './pages/Services'
import Settings from './pages/Settings'
import Users from './pages/Users'
import AdminShell from './pages/AdminShell'
import AdminScans from './pages/AdminScans'
import AdminAudit from './pages/AdminAudit'
import AdminPermissions from './pages/AdminPermissions'

function RequireAuth({ children }: { children: ReactNode }) {
  const { user, authChecked } = useApp()
  if (!authChecked) return <div className="boot"><Spinner size={28} /></div>
  if (!user) return <Navigate to="/login" replace />
  if (!user.termsAccepted) return <TermsGate />
  return children
}

export default function App() {
  return (
    <AppProvider>
      <CurrentScanProvider>
        {/* HashRouter: istənilən static hostda və FastAPI altında əlavə route konfiqi olmadan işləyir */}
        <HashRouter>
          <Routes>
            <Route path="/login" element={<Login />} />
            <Route path="/register" element={<Login />} />
            <Route path="/terms" element={<TermsPage />} />
            <Route element={<RequireAuth><Layout /></RequireAuth>}>
              <Route index element={<Home />} />
              <Route path="scan/:scanId" element={<ScanShell />}>
                <Route index element={<Overview />} />
                <Route path="assets" element={<Assets />} />
                <Route path="services" element={<Services />} />
                <Route path="certificates" element={<Certificates />} />
                <Route path="lookalikes" element={<Lookalikes />} />
                <Route path="findings" element={<Findings />} />
                <Route path="changes" element={<Changes />} />
              </Route>
              <Route path="settings" element={<Settings />} />
              <Route path="admin" element={<AdminShell />}>
                <Route index element={<Navigate to="users" replace />} />
                <Route path="users" element={<Users />} />
                <Route path="scans" element={<AdminScans />} />
                <Route path="audit" element={<AdminAudit />} />
                <Route path="permissions" element={<AdminPermissions />} />
              </Route>
              <Route path="users" element={<Navigate to="/admin/users" replace />} />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Route>
          </Routes>
        </HashRouter>
      </CurrentScanProvider>
    </AppProvider>
  )
}
