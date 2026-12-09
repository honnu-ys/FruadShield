import { useCallback, useEffect, useState } from 'react';
import { MotionConfig } from 'motion/react';
import { Footer } from './components/Footer';
import { Navbar, PAGE_PATHS, pathToPage, type AppPage } from './components/Navbar';
import { AwarenessPage } from './pages/AwarenessPage';
import { CasesPage } from './pages/CasesPage';
import { DashboardPage } from './pages/DashboardPage';
import { LandingPage } from './pages/LandingPage';
import { ScannerPage } from './pages/ScannerPage';
import { checkApiHealth } from './services/api';
import type { ContentTypeInput } from './types/fraud';

export default function App() {
  const [activePage, setActivePage] = useState<AppPage>(() => pathToPage(window.location.pathname));
  const [engineMode, setEngineMode] = useState<'checking' | 'live_api' | 'local_demo'>('checking');
  const [scannerPrefill, setScannerPrefill] = useState<{
    content: string;
    type: ContentTypeInput;
  }>({ content: '', type: 'auto' });

  // Sync browser URL routing cleanly with back/forward support
  useEffect(() => {
    const onPopState = () => {
      setActivePage(pathToPage(window.location.pathname));
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  // Silent startup health check — never throws unhandled errors or console noise if external API is unreachable
  useEffect(() => {
    let active = true;
    checkApiHealth()
      .then(() => {
        if (active) setEngineMode('live_api');
      })
      .catch(() => {
        if (active) setEngineMode('local_demo');
      });
    return () => {
      active = false;
    };
  }, []);

  const handleNavigate = useCallback((page: AppPage) => {
    setActivePage(page);
    const targetPath = PAGE_PATHS[page];
    if (window.location.pathname !== targetPath) {
      window.history.pushState({}, '', targetPath);
    }
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  const handleOpenInScanner = useCallback(
    (content: string, contentType: ContentTypeInput) => {
      setScannerPrefill({ content, type: contentType });
      handleNavigate('scanner');
    },
    [handleNavigate]
  );

  return (
    <MotionConfig reducedMotion="user">
      <div className="flex min-h-screen flex-col bg-[#101319] text-[#E9E4D9]">
        <Navbar activePage={activePage} engineMode={engineMode} onNavigate={handleNavigate} />

        <main className="flex-1">
          {activePage === 'landing' && <LandingPage onNavigate={handleNavigate} />}
          {activePage === 'scanner' && (
            <ScannerPage
              initialContent={scannerPrefill.content}
              initialType={scannerPrefill.type}
              engineMode={engineMode}
              onModeChange={setEngineMode}
            />
          )}
          {activePage === 'dashboard' && (
            <DashboardPage
              engineMode={engineMode}
              onModeChange={setEngineMode}
              onNavigate={handleNavigate}
              onOpenInScanner={handleOpenInScanner}
            />
          )}
          {activePage === 'cases' && <CasesPage />}
          {activePage === 'awareness' && <AwarenessPage onNavigate={handleNavigate} />}
        </main>

        <Footer onNavigate={handleNavigate} />
      </div>
    </MotionConfig>
  );
}
