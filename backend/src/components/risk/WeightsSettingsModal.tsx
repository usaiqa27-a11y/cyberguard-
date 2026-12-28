import React, { useState, useEffect } from 'react';
import { Modal } from '../common/Modal';
import { ModuleWeights, DEFAULT_WEIGHTS, getStoredWeights, saveStoredWeights } from '../../lib/riskEngine';
import { useToast } from '../../context/ToastContext';
import { Sliders, RotateCcw } from 'lucide-react';

interface WeightsSettingsModalProps {
  isOpen: boolean;
  onClose: () => void;
  onWeightsUpdated?: (weights: ModuleWeights) => void;
}

export const WeightsSettingsModal: React.FC<WeightsSettingsModalProps> = ({
  isOpen,
  onClose,
  onWeightsUpdated,
}) => {
  const { showToast } = useToast();
  const [weights, setWeights] = useState<ModuleWeights>(DEFAULT_WEIGHTS);

  useEffect(() => {
    if (isOpen) {
      setWeights(getStoredWeights());
    }
  }, [isOpen]);

  const handleChange = (key: keyof ModuleWeights, val: number) => {
    setWeights(prev => ({ ...prev, [key]: val / 100 }));
  };

  const totalPercent = Math.round(
    (weights.password + weights.url + weights.email + weights.practices) * 100
  );

  const handleReset = () => {
    setWeights(DEFAULT_WEIGHTS);
  };

  const handleSave = () => {
    saveStoredWeights(weights);
    showToast('Risk engine calculation weights updated successfully!', 'success');
    onWeightsUpdated?.(weights);
    onClose();
  };

  return (
    <Modal isOpen={isOpen} onClose={onClose} title="Configure Cyber Risk Engine Weights" maxWidth="md">
      <div className="space-y-4 text-xs">
        <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
          Customize the contribution of each security vector to your overall CyberGuard score.
          Weights are normalized when evaluating risk levels.
        </p>

        <div className="space-y-4 pt-2">
          {/* Password */}
          <div>
            <div className="flex justify-between font-semibold text-slate-800 dark:text-slate-200 mb-1.5">
              <span>Password Health</span>
              <span className="font-mono text-cyan-600 dark:text-cyan-400">
                {Math.round(weights.password * 100)}%
              </span>
            </div>
            <input
              type="range"
              min="0"
              max="100"
              step="5"
              value={Math.round(weights.password * 100)}
              onChange={e => handleChange('password', Number(e.target.value))}
              className="w-full accent-cyan-500 cursor-pointer"
            />
          </div>

          {/* URL */}
          <div>
            <div className="flex justify-between font-semibold text-slate-800 dark:text-slate-200 mb-1.5">
              <span>URL / Phishing Detection</span>
              <span className="font-mono text-cyan-600 dark:text-cyan-400">
                {Math.round(weights.url * 100)}%
              </span>
            </div>
            <input
              type="range"
              min="0"
              max="100"
              step="5"
              value={Math.round(weights.url * 100)}
              onChange={e => handleChange('url', Number(e.target.value))}
              className="w-full accent-cyan-500 cursor-pointer"
            />
          </div>

          {/* Email */}
          <div>
            <div className="flex justify-between font-semibold text-slate-800 dark:text-slate-200 mb-1.5">
              <span>Email Threat Scanner</span>
              <span className="font-mono text-cyan-600 dark:text-cyan-400">
                {Math.round(weights.email * 100)}%
              </span>
            </div>
            <input
              type="range"
              min="0"
              max="100"
              step="5"
              value={Math.round(weights.email * 100)}
              onChange={e => handleChange('email', Number(e.target.value))}
              className="w-full accent-cyan-500 cursor-pointer"
            />
          </div>

          {/* Practices */}
          <div>
            <div className="flex justify-between font-semibold text-slate-800 dark:text-slate-200 mb-1.5">
              <span>Security Hygiene Practices</span>
              <span className="font-mono text-cyan-600 dark:text-cyan-400">
                {Math.round(weights.practices * 100)}%
              </span>
            </div>
            <input
              type="range"
              min="0"
              max="100"
              step="5"
              value={Math.round(weights.practices * 100)}
              onChange={e => handleChange('practices', Number(e.target.value))}
              className="w-full accent-cyan-500 cursor-pointer"
            />
          </div>
        </div>

        <div className="p-3 rounded-lg bg-slate-50 dark:bg-dark-card border border-slate-200 dark:border-dark-border flex items-center justify-between">
          <span className="text-slate-600 dark:text-slate-400 font-medium">Total Assigned Sum:</span>
          <span
            className={`font-mono font-bold ${
              totalPercent === 100 ? 'text-emerald-500' : 'text-amber-500'
            }`}
          >
            {totalPercent}% {totalPercent !== 100 && '(auto-normalized to 100%)'}
          </span>
        </div>

        <div className="flex items-center justify-between pt-3 border-t border-slate-200 dark:border-dark-border">
          <button
            type="button"
            onClick={handleReset}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reset Defaults (25% each)</span>
          </button>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={onClose}
              className="px-3 py-1.5 text-xs font-semibold rounded-lg border border-slate-200 dark:border-dark-border hover:bg-slate-100 dark:hover:bg-dark-card"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={handleSave}
              className="flex items-center gap-1.5 px-4 py-1.5 text-xs font-semibold rounded-lg bg-cyan-500 hover:bg-cyan-600 text-white shadow-sm"
            >
              <Sliders className="w-3.5 h-3.5" />
              <span>Apply Weights</span>
            </button>
          </div>
        </div>
      </div>
    </Modal>
  );
};
