import { MotionConfig } from "framer-motion";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";

import { Layout } from "./components/layout";
import { AboutPage } from "./pages/about_page";
import { CheckPage } from "./pages/check_page";
import { HistoryPage } from "./pages/history_page";
import { HomePage } from "./pages/home_page";
import { ShareTargetPage } from "./pages/share_target_page";
import { VerifyPage } from "./pages/verify_page";

export function AppRoutes() {
  return (
    <Layout>
      <Routes>
        <Route path="/" element={<HomePage />} />
        <Route path="/check/:check_id" element={<CheckPage />} />
        <Route path="/verify" element={<VerifyPage />} />
        <Route path="/history" element={<HistoryPage />} />
        <Route path="/share-target" element={<ShareTargetPage />} />
        <Route path="/about" element={<AboutPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Layout>
  );
}

export function App() {
  return (
    <MotionConfig reducedMotion="user">
      <BrowserRouter basename={import.meta.env.BASE_URL}>
        <AppRoutes />
      </BrowserRouter>
    </MotionConfig>
  );
}
