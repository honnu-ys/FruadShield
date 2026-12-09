import type { AppPage } from './Navbar';

interface FooterProps {
  onNavigate: (page: AppPage) => void;
}

export function Footer({ onNavigate }: FooterProps) {
  const handleNav = (page: AppPage) => {
    onNavigate(page);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  return (
    <footer className="border-t border-[#252B35] bg-[#101319] py-10">
      <div className="mx-auto flex max-w-7xl flex-col gap-6 px-6 md:flex-row md:items-center md:justify-between">
        <div>
          <span className="font-display text-base font-bold tracking-tight text-[#E9E4D9]">
            FraudShield
          </span>
          <p className="mt-1.5 max-w-md text-xs leading-relaxed text-[#9299A5]">
            Static URL and message threat analysis plus evidentiary Permanent Fund Token tracing. Links are never opened or fetched during analysis.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-6 text-xs text-[#9299A5]">
          <button type="button" onClick={() => handleNav('landing')} className="hover:text-[#E9E4D9] transition-colors cursor-pointer">
            Home
          </button>
          <button type="button" onClick={() => handleNav('scanner')} className="hover:text-[#E9E4D9] transition-colors cursor-pointer">
            Scanner
          </button>
          <button type="button" onClick={() => handleNav('dashboard')} className="hover:text-[#E9E4D9] transition-colors cursor-pointer">
            Dashboard
          </button>
          <button type="button" onClick={() => handleNav('cases')} className="hover:text-[#E9E4D9] transition-colors cursor-pointer">
            Fund Token
          </button>
          <button type="button" onClick={() => handleNav('awareness')} className="hover:text-[#E9E4D9] transition-colors cursor-pointer">
            Awareness
          </button>
        </div>
      </div>
    </footer>
  );
}
