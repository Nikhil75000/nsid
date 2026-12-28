import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AppProvider } from './context/AppContext';
import { AccountPortal } from './pages/account/AccountPortal';
import { AdminConsole } from './pages/admin/AdminConsole';
import {
  AccountChooserPage,
  ConsentPage,
  DeviceVerifyPage,
  ForgotPasswordPage,
  LoginPage,
  LogoutConfirmPage,
  OAuthErrorPage,
  ResetPasswordPage,
  SignupPage,
  VerifyEmailPage,
} from './pages/auth/AuthPages';
import { DeveloperConsole } from './pages/developer/DeveloperConsole';
import { HomePage } from './pages/HomePage';

export function App() {
  return (
    <AppProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/" element={<HomePage />} />
          <Route path="/login" element={<LoginPage />} />
          <Route path="/signup" element={<SignupPage />} />
          <Route path="/select-account" element={<AccountChooserPage />} />
          <Route path="/consent" element={<ConsentPage />} />
          <Route path="/device" element={<DeviceVerifyPage />} />
          <Route path="/forgot-password" element={<ForgotPasswordPage />} />
          <Route path="/reset-password" element={<ResetPasswordPage />} />
          <Route path="/verify-email" element={<VerifyEmailPage />} />
          <Route path="/logout-confirm" element={<LogoutConfirmPage />} />
          <Route path="/oauth-error" element={<OAuthErrorPage />} />
          <Route path="/account/*" element={<AccountPortal />} />
          <Route path="/developer/*" element={<DeveloperConsole />} />
          <Route path="/admin/*" element={<AdminConsole />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </AppProvider>
  );
}
