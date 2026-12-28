import React, { useState } from 'react';
import { PracticesQuestionnaire } from '../components/practices/PracticesQuestionnaire';
import { apiClient } from '../api/client';
import { getLatestModuleScores, getStoredWeights, saveLatestModuleScore } from '../lib/riskEngine';
import { useToast } from '../context/ToastContext';
import { ClipboardCheck, Save } from 'lucide-react';
import { useNavigate } from 'react-router-dom';

export const PracticesPage: React.FC = () => {
  const { showToast } = useToast();
  const navigate = useNavigate();
  const [currentScore, setCurrentScore] = useState(100);
  const [answers, setAnswers] = useState<Record<string, string>>({});
  const [isSaving, setIsSaving] = useState(false);

  const handleAnswersChange = (score: number, updatedAnswers: Record<string, string>) => {
    setCurrentScore(score);
    setAnswers(updatedAnswers);
    saveLatestModuleScore('practices', score);
  };

  const handleSaveAssessment = async () => {
    setIsSaving(true);
    try {
      const latestScores = getLatestModuleScores();
      saveLatestModuleScore('practices', currentScore);
      // Feed real latest module scores + questionnaire answers + stored weights into Risk Engine
      await apiClient.risk.assess(
        {
          password: latestScores.password,
          url: latestScores.url,
          email: latestScores.email,
          practices: currentScore,
        },
        getStoredWeights(),
        Object.keys(answers).length > 0 ? answers : undefined
      );
      showToast('Cyber hygiene assessment saved to Risk Engine history!', 'success');
      navigate('/dashboard');
    } catch (err: any) {
      console.error('Failed to submit practices assessment', err);
      showToast(err?.message || 'Failed to save assessment to backend.', 'error');
    } finally {
      setIsSaving(false);
    }
  };

  return (
    <div className="space-y-6 max-w-4xl mx-auto">
      <div className="flex items-center justify-between flex-wrap gap-4">
        <div>
          <div className="flex items-center gap-2.5 mb-1">
            <div className="p-2 rounded-lg bg-cyan-500/10 text-cyan-500 border border-cyan-500/20">
              <ClipboardCheck className="w-5 h-5" />
            </div>
            <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
              Cyber Hygiene Practices Questionnaire
            </h1>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Answers directly influence your overall CyberGuard composite score and prioritized security remediation roadmap.
          </p>
        </div>

        <button
          onClick={handleSaveAssessment}
          disabled={isSaving}
          className="flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-600 text-white font-semibold text-xs shadow-sm transition-colors disabled:opacity-50"
        >
          <Save className="w-4 h-4" />
          <span>{isSaving ? 'Saving...' : 'Save & Update Dashboard'}</span>
        </button>
      </div>

      <PracticesQuestionnaire onAnswersChange={handleAnswersChange} />
    </div>
  );
};
