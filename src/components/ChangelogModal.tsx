import React, { useState, useEffect } from 'react';
import {
  Sparkles,
  CheckCircle2,
  ExternalLink,
  Bell,
  Clock,
  ShieldCheck,
  X,
  Layers,
  Check
} from 'lucide-react';

export interface ChangelogItem {
  id: string;
  toolId?: string;
  title: string;
  version: string;
  date: string;
  description: string;
  badge: string;
}

export const OFFICIAL_CHANGELOG_ITEMS: ChangelogItem[] = [
  {
    id: 'feat-adv-forensic-suite',
    toolId: 'advanced_forensic_suite',
    title: 'مختبر التحقيق المتقدم (Advanced Forensic Suite)',
    version: 'v3.5.0',
    date: '2026-11-25',
    description: 'إضافة 4 أدوات تحقيق حقيقية ومستقلة: محرك استخبارات OSINT والتسريبات عبر XposedOrNot و GitHub/Reddit، محلل المستندات وملفات PDF/DOCX، محلل حزم APK الثابت، ومتتبع المعاملات المالية الحية عبر Mempool.space.',
    badge: 'جديد كلياً',
  },
  {
    id: 'feat-site-controls',
    toolId: 'profile',
    title: 'لوحة التحكم الإداري لشريط التنبيهات والصيانة',
    version: 'v3.4.2',
    date: '2026-11-23',
    description: 'إمكانية تفعيل وإدارة شريط التنبيهات الحية للمنصة ووضع الصيانة المؤقت للأدوات والأقسام مباشرة من لوحة الإدارة مع قواعد أمان Firestore صارمة للمالك والأدمن.',
    badge: 'تحديث رئيسي',
  },
  {
    id: 'feat-live-voice-gemini',
    toolId: 'live_voice',
    title: 'مساعد الصوت الحي التفاعلي (Gemini Live Audio)',
    version: 'v3.4.0',
    date: '2026-11-20',
    description: 'تفعيل جلسات المحادثة الصوتية الحية الثنائية الاتجاه مع نموذج gemini-3.8-live مع دعم التحويل التلقائي لمسار HTTP Serverless.',
    badge: 'ميزة متقدمة',
  },
  {
    id: 'feat-chain-custody',
    toolId: 'custody',
    title: 'سلسلة الحيازة الرقمية المشفرة (Chain of Custody)',
    version: 'v3.3.1',
    date: '2026-11-15',
    description: 'سجل حيازة مشفر بالكامل يعتمد على سلسلة الـ HMAC SHA-256 لتتبع حركة الأدلة الرقمية ومنع أي تلاعب.',
    badge: 'أمان وتوثيق',
  },
];

const STORAGE_KEY_READ_ITEMS = 'sovereign_read_changelog_ids_v1';

export function getReadChangelogIds(): string[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY_READ_ITEMS);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function markChangelogItemAsRead(id: string): string[] {
  const current = getReadChangelogIds();
  if (!current.includes(id)) {
    const updated = [...current, id];
    try {
      localStorage.setItem(STORAGE_KEY_READ_ITEMS, JSON.stringify(updated));
    } catch {}
    return updated;
  }
  return current;
}

export function markAllChangelogAsRead(): string[] {
  const allIds = OFFICIAL_CHANGELOG_ITEMS.map((i) => i.id);
  try {
    localStorage.setItem(STORAGE_KEY_READ_ITEMS, JSON.stringify(allIds));
  } catch {}
  return allIds;
}

interface ChangelogModalProps {
  isOpen: boolean;
  onClose: () => void;
  onNavigateToTool: (toolId: string) => void;
  onStateUpdate: () => void;
}

export const ChangelogModal: React.FC<ChangelogModalProps> = ({
  isOpen,
  onClose,
  onNavigateToTool,
  onStateUpdate,
}) => {
  const [readIds, setReadIds] = useState<string[]>([]);

  useEffect(() => {
    setReadIds(getReadChangelogIds());
  }, [isOpen]);

  if (!isOpen) return null;

  const handleMarkRead = (id: string) => {
    const next = markChangelogItemAsRead(id);
    setReadIds([...next]);
    onStateUpdate();
  };

  const handleMarkAllRead = () => {
    const next = markAllChangelogAsRead();
    setReadIds([...next]);
    onStateUpdate();
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-md animate-fadeIn" dir="rtl">
      <div className="bg-slate-900 border border-indigo-900/60 rounded-3xl w-full max-w-2xl max-h-[90vh] overflow-hidden shadow-2xl flex flex-col">
        {/* Header */}
        <div className="p-6 bg-gradient-to-l from-indigo-950 via-slate-900 to-slate-900 border-b border-indigo-900/40 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="p-3 bg-indigo-500/20 border border-indigo-500/30 rounded-2xl text-indigo-400">
              <Sparkles className="w-6 h-6 animate-pulse" />
            </div>
            <div>
              <h2 className="text-xl font-bold text-white">سجل التحديثات والميزات الجديدة</h2>
              <p className="text-gray-400 text-xs mt-0.5">آخر الترقيات والأدوات المضافة إلى منصة Sovereign Forensic Engine</p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-2 bg-slate-800 hover:bg-slate-700 text-gray-400 hover:text-white rounded-xl transition-all"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Content Body */}
        <div className="p-6 overflow-y-auto space-y-4 flex-1">
          <div className="flex items-center justify-between pb-2">
            <span className="text-xs text-gray-400 font-mono">
              إجمالي التحديثات: {OFFICIAL_CHANGELOG_ITEMS.length} | غير المقروءة: {OFFICIAL_CHANGELOG_ITEMS.filter(i => !readIds.includes(i.id)).length}
            </span>
            {OFFICIAL_CHANGELOG_ITEMS.some(i => !readIds.includes(i.id)) && (
              <button
                onClick={handleMarkAllRead}
                className="px-3 py-1.5 bg-indigo-600/20 hover:bg-indigo-600/30 text-indigo-300 border border-indigo-500/30 rounded-xl text-xs font-semibold flex items-center gap-1.5 transition-all"
              >
                <Check className="w-3.5 h-3.5" />
                تحديد الكل كمقروء
              </button>
            )}
          </div>

          <div className="space-y-3">
            {OFFICIAL_CHANGELOG_ITEMS.map((item) => {
              const isRead = readIds.includes(item.id);
              return (
                <div
                  key={item.id}
                  className={`p-5 rounded-2xl border transition-all ${
                    isRead
                      ? 'bg-slate-950/60 border-slate-800/80 text-gray-300'
                      : 'bg-indigo-950/20 border-indigo-500/40 shadow-lg shadow-indigo-500/5 text-white'
                  }`}
                >
                  <div className="flex items-start justify-between gap-4 mb-2">
                    <div className="flex items-center gap-2.5">
                      <span className="px-2.5 py-0.5 rounded-full bg-indigo-500/20 border border-indigo-500/30 text-indigo-300 text-[10px] font-mono font-bold">
                        {item.version}
                      </span>
                      <span className="px-2.5 py-0.5 rounded-full bg-emerald-500/20 border border-emerald-500/30 text-emerald-300 text-[10px] font-bold">
                        {item.badge}
                      </span>
                      <div className="flex items-center gap-1 text-gray-400 text-[11px] font-mono">
                        <Clock className="w-3 h-3" />
                        {item.date}
                      </div>
                    </div>
                    {!isRead && (
                      <span className="px-2 py-0.5 bg-amber-500/20 text-amber-300 border border-amber-500/30 rounded-md text-[10px] font-bold animate-pulse">
                        جديد
                      </span>
                    )}
                  </div>

                  <h3 className="text-base font-bold text-white mb-1.5">{item.title}</h3>
                  <p className="text-gray-300 text-xs leading-relaxed mb-4">{item.description}</p>

                  <div className="flex items-center justify-between pt-3 border-t border-slate-800/80">
                    <button
                      onClick={() => handleMarkRead(item.id)}
                      className="text-xs text-gray-400 hover:text-white flex items-center gap-1.5 transition-all"
                    >
                      <CheckCircle2 className={`w-4 h-4 ${isRead ? 'text-emerald-400' : 'text-gray-500'}`} />
                      <span>{isRead ? 'تم الاطلاع عليها' : 'تمييز كمقروء'}</span>
                    </button>

                    {item.toolId && (
                      <button
                        onClick={() => {
                          handleMarkRead(item.id);
                          onNavigateToTool(item.toolId!);
                          onClose();
                        }}
                        className="px-4 py-2 bg-indigo-600 hover:bg-indigo-500 text-white rounded-xl text-xs font-semibold flex items-center gap-1.5 shadow-lg shadow-indigo-600/20 transition-all"
                      >
                        <span>فتح الأداة مباشرة</span>
                        <ExternalLink className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Footer */}
        <div className="p-4 bg-slate-950 border-t border-slate-800 flex justify-end">
          <button
            onClick={onClose}
            className="px-6 py-2.5 bg-slate-800 hover:bg-slate-700 text-white rounded-xl text-xs font-semibold transition-all"
          >
            إغلاق
          </button>
        </div>
      </div>
    </div>
  );
};
