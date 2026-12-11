import React, { useState } from 'react';
import { Download, Smartphone, X, Check } from 'lucide-react';
import { usePWAInstall } from '../hooks/usePWAInstall';

export const PWAInstallButton: React.FC = () => {
  const { isInstallable, isInstalled, isIOS, install } = usePWAInstall();
  const [showIOSGuide, setShowIOSGuide] = useState(false);

  // If already installed in standalone mode, don't show
  if (isInstalled) {
    return null;
  }

  // Chromium / Android / Desktop flow
  if (isInstallable) {
    return (
      <button
        onClick={install}
        className="flex items-center space-x-1.5 px-3 py-1.5 text-xs font-semibold bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-500 hover:to-cyan-500 text-white rounded-lg transition-all shadow-md shadow-blue-900/30"
        title="Install CVEDB as a desktop or mobile application"
      >
        <Download className="w-3.5 h-3.5" />
        <span>Install App</span>
      </button>
    );
  }

  // iOS Safari flow
  if (isIOS) {
    return (
      <>
        <button
          onClick={() => setShowIOSGuide(true)}
          className="flex items-center space-x-1.5 px-3 py-1.5 text-xs font-medium bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-700/60 rounded-lg transition-colors"
          title="Install on iOS Home Screen"
        >
          <Smartphone className="w-3.5 h-3.5 text-cyan-400" />
          <span>Install PWA</span>
        </button>

        {showIOSGuide && (
          <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
            <div className="w-full max-w-sm rounded-2xl bg-slate-900 border border-slate-800 p-6 shadow-2xl text-slate-200 relative">
              <button
                onClick={() => setShowIOSGuide(false)}
                className="absolute top-4 right-4 p-1 text-slate-400 hover:text-white rounded-lg hover:bg-slate-800"
              >
                <X className="w-4 h-4" />
              </button>

              <div className="flex items-center space-x-3 mb-4">
                <div className="p-2.5 bg-blue-600/20 text-cyan-400 rounded-xl border border-blue-500/30">
                  <Smartphone className="w-6 h-6" />
                </div>
                <div>
                  <h3 className="text-base font-bold text-white">Install on iOS</h3>
                  <p className="text-xs text-slate-400">Add CVEDB to your iPhone or iPad home screen</p>
                </div>
              </div>

              <div className="space-y-3 text-xs text-slate-300">
                <div className="flex items-start space-x-2.5">
                  <span className="flex items-center justify-center w-5 h-5 rounded-full bg-slate-800 text-cyan-400 font-bold shrink-0">1</span>
                  <p>Tap the <span className="font-semibold text-white">Share</span> button in the Safari bottom toolbar.</p>
                </div>
                <div className="flex items-start space-x-2.5">
                  <span className="flex items-center justify-center w-5 h-5 rounded-full bg-slate-800 text-cyan-400 font-bold shrink-0">2</span>
                  <p>Scroll down and select <span className="font-semibold text-white">"Add to Home Screen"</span>.</p>
                </div>
                <div className="flex items-start space-x-2.5">
                  <span className="flex items-center justify-center w-5 h-5 rounded-full bg-slate-800 text-cyan-400 font-bold shrink-0">3</span>
                  <p>Launch CVEDB directly with instant offline vulnerability caching!</p>
                </div>
              </div>

              <button
                onClick={() => setShowIOSGuide(false)}
                className="mt-6 w-full py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold rounded-lg transition-colors"
              >
                Got It
              </button>
            </div>
          </div>
        )}
      </>
    );
  }

  return null;
};
