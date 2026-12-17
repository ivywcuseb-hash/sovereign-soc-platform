import React, { useState } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  Globe,
  Server,
  Lock,
  FileText,
  Database,
  Search,
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  RefreshCw,
  Hash,
  Terminal,
  Activity,
  Layers,
  Smartphone,
  Phone
} from 'lucide-react';
import { collection, addDoc, getDocs, query, where, limit } from 'firebase/firestore';
import { db } from '../firebase';

interface IqCyberDefenseCenterLabProps {
  currentInvestigationId?: string;
  userUid?: string;
  onNotify: (message: string, type?: 'success' | 'error' | 'warning') => void;
}

export const IqCyberDefenseCenterLab: React.FC<IqCyberDefenseCenterLabProps> = ({
  currentInvestigationId,
  userUid,
  onNotify,
}) => {
  const [activeTab, setActiveTab] = useState<'phishing' | 'asn' | 'auditor' | 'extortion' | 'whatsapp' | 'phone_info'>('phishing');
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);

  // 1. Phishing & Homograph Detector State
  const [phishInput, setPhishInput] = useState('');
  const [phishResult, setPhishResult] = useState<any>(null);

  // 2. ASN & ISP Lookup State
  const [asnInput, setAsnInput] = useState('');
  const [asnResult, setAsnResult] = useState<any>(null);

  // 3. Domain Security Auditor State
  const [auditDomainInput, setAuditDomainInput] = useState('');
  const [auditResult, setAuditResult] = useState<any>(null);

  // 4. Extortion Evidence Kit State
  const [extortTitle, setExtortTitle] = useState('');
  const [extortTarget, setExtortTarget] = useState('');
  const [extortSeverity, setExtortSeverity] = useState<'حرج' | 'مرتفع' | 'متوسط'>('حرج');
  const [extortNotes, setExtortNotes] = useState('');
  const [extortFiles, setExtortFiles] = useState<File[]>([]);
  const [submittedExtortions, setSubmittedExtortions] = useState<any[]>([]);

  // 5. WhatsApp & Phone Incident Analyzer State
  const [waPhoneInput, setWaPhoneInput] = useState('');
  const [waMessageInput, setWaMessageInput] = useState('');
  const [waLinkInput, setWaLinkInput] = useState('');
  const [waAnalysisResult, setWaAnalysisResult] = useState<any>(null);
  const [savingWa, setSavingWa] = useState(false);

  // 6. Real Phone Info State & Instant Analyzer
  const [realPhoneInput, setRealPhoneInput] = useState('');
  const [realPhoneSha256, setRealPhoneSha256] = useState('');
  const [realPhoneSealTime, setRealPhoneSealTime] = useState('');
  const [savingPhoneInfo, setSavingPhoneInfo] = useState(false);
  const [firestorePhoneIndex, setFirestorePhoneIndex] = useState<Array<{
    id: string;
    source: 'evidence' | 'investigations' | 'forensic_reports';
    recordType: string;
    title: string;
    createdAt?: string;
    searchableText: string;
    linkedUrls: string[];
  }>>([]);
  const [loadingPhoneRecords, setLoadingPhoneRecords] = useState(false);
  const [phoneRecordsLoadedOnce, setPhoneRecordsLoadedOnce] = useState(false);

  const extractLinksFromText = (text: string): string[] => {
    if (!text) return [];
    const matches = text.match(/(?:https?:\/\/[^\s"'<>\\)]+|(?<![\w.-])(?:[a-zA-Z0-9-]+\.)+(?:iq|com|net|org|gov|edu|info|io|co|me|ly|biz)(?:\/[^\s"'<>\\)]*)?)/gi) || [];
    const cleaned = matches
      .map((m) => m.replace(/[.,;:!?]+$/, '').trim())
      .filter((m) => {
        if (!m || m.length < 4) return false;
        // Exclude accidental version/file tokens like example.json
        if (/\.(json|pdf|png|jpg|jpeg|txt|csv|log|ts|tsx)$/i.test(m)) return false;
        return true;
      });
    return Array.from(new Set(cleaned)).slice(0, 6);
  };

  const loadUserFirestorePhoneIndex = React.useCallback(async () => {
    if (!userUid) {
      setFirestorePhoneIndex([]);
      return;
    }
    setLoadingPhoneRecords(true);
    try {
      const [evSnap, invSnap, repSnap] = await Promise.all([
        getDocs(query(collection(db, 'evidence'), where('userId', '==', userUid), limit(100))),
        getDocs(query(collection(db, 'investigations'), where('userId', '==', userUid), limit(50))),
        getDocs(query(collection(db, 'forensic_reports'), where('userId', '==', userUid), limit(50))),
      ]);

      const rows: Array<{
        id: string;
        source: 'evidence' | 'investigations' | 'forensic_reports';
        recordType: string;
        title: string;
        createdAt?: string;
        searchableText: string;
        linkedUrls: string[];
      }> = [];

      evSnap.forEach((docSnap) => {
        const d = docSnap.data();
        const fileName = String(d.fileName || 'دليل رقمي');
        let recordType = 'دليل رقمي (Evidence Vault)';
        if (fileName.startsWith('فحص رقم:')) {
          recordType = 'فحص رقم هاتف (Real Phone Info)';
        } else if (fileName.startsWith('حادثة واتساب:')) {
          recordType = 'حادثة واتساب (WhatsApp Incident)';
        } else if (fileName.startsWith('بلاغ ابتزاز:')) {
          recordType = 'بلاغ ابتزاز رقمي (Extortion Report)';
        }
        const rawJson = JSON.stringify({
          fileName: d.fileName,
          verdict: d.analysis?.verdict,
          report: d.analysis?.report,
        });
        const candidateLinks = [
          d.analysis?.report?.linkAnalyzed,
          d.analysis?.report?.linkInspection?.rawUrl,
          d.analysis?.report?.linkInspection?.hostname,
          d.analysis?.report?.targetIdentifier,
          ...extractLinksFromText(rawJson),
        ].filter((v): v is string => typeof v === 'string' && v.trim().length > 3);

        rows.push({
          id: docSnap.id,
          source: 'evidence',
          recordType,
          title: fileName,
          createdAt: typeof d.createdAt === 'string' ? d.createdAt : undefined,
          searchableText: rawJson,
          linkedUrls: Array.from(new Set(candidateLinks)).slice(0, 5),
        });
      });

      invSnap.forEach((docSnap) => {
        const d = docSnap.data();
        const rawJson = JSON.stringify({
          title: d.title,
          description: d.description,
          caseNumber: d.caseNumber,
        });
        rows.push({
          id: docSnap.id,
          source: 'investigations',
          recordType: 'تحقيق نشط (Investigation)',
          title: String(d.title || 'تحقيق نشط'),
          createdAt: typeof d.createdAt === 'string' ? d.createdAt : undefined,
          searchableText: rawJson,
          linkedUrls: extractLinksFromText(rawJson),
        });
      });

      repSnap.forEach((docSnap) => {
        const d = docSnap.data();
        const rawJson = JSON.stringify({
          title: d.title,
          caseNumber: d.caseNumber,
          summary: d.summary,
        });
        rows.push({
          id: docSnap.id,
          source: 'forensic_reports',
          recordType: 'تقرير جنائي مختوم (Forensic Report)',
          title: String(d.title || d.caseNumber || 'تقرير جنائي'),
          createdAt: typeof d.createdAt === 'string' ? d.createdAt : undefined,
          searchableText: rawJson,
          linkedUrls: extractLinksFromText(rawJson),
        });
      });

      setFirestorePhoneIndex(rows);
      setPhoneRecordsLoadedOnce(true);
    } catch {
      // ignore read errors silently for guest/offline state
    } finally {
      setLoadingPhoneRecords(false);
    }
  }, [userUid]);

  React.useEffect(() => {
    if (activeTab === 'phone_info' && userUid && !phoneRecordsLoadedOnce) {
      void loadUserFirestorePhoneIndex();
    }
  }, [activeTab, userUid, phoneRecordsLoadedOnce, loadUserFirestorePhoneIndex]);

  const realPhoneInfo = React.useMemo(() => {
    const raw = realPhoneInput.trim();
    if (!raw) return null;

    const hasInvalidChars = /[^\d+\s\-().]/.test(raw);
    const stripped = raw.replace(/[\s\-().]/g, '');
    const plusMisplaced = stripped.indexOf('+', 1) !== -1;

    let normalizedE164 = '';
    if (stripped.startsWith('00')) {
      normalizedE164 = `+${stripped.slice(2).replace(/\D/g, '')}`;
    } else if (stripped.startsWith('07') && /^\d+$/.test(stripped) && stripped.length >= 10 && stripped.length <= 12) {
      // Iraqi local mobile notation 07XXXXXXXXX -> +9647XXXXXXXXX
      normalizedE164 = `+964${stripped.slice(1)}`;
    } else if (stripped.startsWith('0') && /^\d+$/.test(stripped) && stripped.length >= 9 && stripped.length <= 10) {
      // Iraqi local landline notation (e.g. 01..., 040...)
      normalizedE164 = `+964${stripped.slice(1)}`;
    } else if (stripped.startsWith('+')) {
      normalizedE164 = `+${stripped.slice(1).replace(/\D/g, '')}`;
    } else {
      const onlyD = stripped.replace(/\D/g, '');
      normalizedE164 = onlyD ? `+${onlyD}` : '';
    }

    const e164Digits = normalizedE164.replace(/\D/g, '');
    const totalDigits = e164Digits.length;

    const COUNTRIES: Array<{
      code: string;
      name: string;
      timezone: string;
      minNational: number;
      maxNational: number;
      localPrefix: string;
      classify: (nat: string) => {
        lineType: string;
        carrierOrRange: string;
        prefixSegment: string;
        subscriberSegment: string;
      };
    }> = [
      {
        code: '964',
        name: 'العراق (Iraq)',
        timezone: 'Asia/Baghdad (UTC+03:00)',
        minNational: 8,
        maxNational: 10,
        localPrefix: '0',
        classify: (nat) => {
          const p3 = nat.slice(0, 3);
          const subMob = nat.slice(3);
          if (/^77/.test(nat)) {
            return {
              lineType: 'محمول (Mobile)',
              carrierOrRange: `آسياسيل (Asiacell - النطاق الفرعي 0${p3})`,
              prefixSegment: p3,
              subscriberSegment: subMob,
            };
          }
          if (/^78/.test(nat)) {
            return {
              lineType: 'محمول (Mobile)',
              carrierOrRange: `زين العراق (Zain Iraq - النطاق الفرعي 0${p3})`,
              prefixSegment: p3,
              subscriberSegment: subMob,
            };
          }
          if (/^79/.test(nat)) {
            return {
              lineType: 'محمول (Mobile)',
              carrierOrRange: `زين العراق / أثير (Zain / Atheer - النطاق 0${p3})`,
              prefixSegment: p3,
              subscriberSegment: subMob,
            };
          }
          if (/^75/.test(nat)) {
            return {
              lineType: 'محمول (Mobile)',
              carrierOrRange: `كورك تيليكوم (Korek Telecom - النطاق الفرعي 0${p3})`,
              prefixSegment: p3,
              subscriberSegment: subMob,
            };
          }
          if (/^76/.test(nat)) {
            return {
              lineType: 'محمول / لاسلكي (Mobile)',
              carrierOrRange: `نطاق اتصالات لاسلكية عراقي (0${p3})`,
              prefixSegment: p3,
              subscriberSegment: subMob,
            };
          }
          if (/^74/.test(nat)) {
            return {
              lineType: 'محمول / بيانات (Mobile)',
              carrierOrRange: `نطاق محمول/بيانات عراقي مخصص (0${p3})`,
              prefixSegment: p3,
              subscriberSegment: subMob,
            };
          }
          if (/^1/.test(nat)) {
            return {
              lineType: 'أرضي (Fixed Landline)',
              carrierOrRange: 'الشبكة الثابتة - بغداد (رمز المنطقة 01)',
              prefixSegment: '1',
              subscriberSegment: nat.slice(1),
            };
          }
          if (/^(30|32|33|36|37|40|42|43|50|53|60|62|66)/.test(nat)) {
            const area = nat.slice(0, 2);
            const areaNames: Record<string, string> = {
              '40': 'البصرة (040)',
              '50': 'كركوك (050)',
              '53': 'السليمانية (053)',
              '60': 'نينوى (060)',
              '62': 'دهوك (062)',
              '66': 'أربيل (066)',
            };
            return {
              lineType: 'أرضي (Fixed Landline)',
              carrierOrRange: areaNames[area] ? `الشبكة الثابتة - ${areaNames[area]}` : `الشبكة الثابتة للمحافظات (رمز المنطقة 0${area})`,
              prefixSegment: area,
              subscriberSegment: nat.slice(2),
            };
          }
          return {
            lineType: 'غير محدد ضمن النطاق القياسي',
            carrierOrRange: 'بادئة عراقية غير مصنفة',
            prefixSegment: nat.slice(0, Math.min(3, nat.length)),
            subscriberSegment: nat.slice(Math.min(3, nat.length)),
          };
        },
      },
      {
        code: '966',
        name: 'المملكة العربية السعودية (Saudi Arabia)',
        timezone: 'Asia/Riyadh (UTC+03:00)',
        minNational: 9,
        maxNational: 9,
        localPrefix: '0',
        classify: (nat) => {
          const p2 = nat.slice(0, 2);
          if (/^(50|53|55)/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: `STC السعودية (نطاق 0${p2})`, prefixSegment: p2, subscriberSegment: nat.slice(2) };
          if (/^(54|56)/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: `موبايلي Mobily (نطاق 0${p2})`, prefixSegment: p2, subscriberSegment: nat.slice(2) };
          if (/^(58|59)/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: `زين السعودية Zain KSA (نطاق 0${p2})`, prefixSegment: p2, subscriberSegment: nat.slice(2) };
          if (/^57/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: `مشغّل محمول افتراضي / متكاملة (0${p2})`, prefixSegment: p2, subscriberSegment: nat.slice(2) };
          if (/^5/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: `مشغّل محمول سعودي (بادئة 0${p2})`, prefixSegment: p2, subscriberSegment: nat.slice(2) };
          if (/^1[1-7]/.test(nat)) return { lineType: 'أرضي (Fixed Landline)', carrierOrRange: `هاتف ثابت إقليمي (0${p2})`, prefixSegment: p2, subscriberSegment: nat.slice(2) };
          return { lineType: 'دولي / خاص', carrierOrRange: 'نطاق أرقام السعودية (+966)', prefixSegment: p2, subscriberSegment: nat.slice(2) };
        },
      },
      {
        code: '971',
        name: 'الإمارات العربية المتحدة (UAE)',
        timezone: 'Asia/Dubai (UTC+04:00)',
        minNational: 9,
        maxNational: 9,
        localPrefix: '0',
        classify: (nat) => {
          const p2 = nat.slice(0, 2);
          if (/^(50|54|56)/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: `اتصالات e& الإمارات (0${p2})`, prefixSegment: p2, subscriberSegment: nat.slice(2) };
          if (/^(52|55|58)/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: `دو du الإمارات (0${p2})`, prefixSegment: p2, subscriberSegment: nat.slice(2) };
          if (/^5/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: `مشغّل محمول إماراتي (بادئة 0${p2})`, prefixSegment: p2, subscriberSegment: nat.slice(2) };
          if (/^[234679]/.test(nat)) return { lineType: 'أرضي (Fixed Landline)', carrierOrRange: `هاتف ثابت إماراتي (0${nat[0]})`, prefixSegment: nat.slice(0, 1), subscriberSegment: nat.slice(1) };
          return { lineType: 'دولي / خاص', carrierOrRange: 'نطاق أرقام الإمارات (+971)', prefixSegment: p2, subscriberSegment: nat.slice(2) };
        },
      },
      {
        code: '962',
        name: 'الأردن (Jordan)',
        timezone: 'Asia/Amman (UTC+03:00)',
        minNational: 9,
        maxNational: 9,
        localPrefix: '0',
        classify: (nat) => {
          const p2 = nat.slice(0, 2);
          if (/^77/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: 'أورنج الأردن (Orange - 077)', prefixSegment: p2, subscriberSegment: nat.slice(2) };
          if (/^78/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: 'أمنية (Umniah - 078)', prefixSegment: p2, subscriberSegment: nat.slice(2) };
          if (/^79/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: 'زين الأردن (Zain - 079)', prefixSegment: p2, subscriberSegment: nat.slice(2) };
          if (/^[2356]/.test(nat)) return { lineType: 'أرضي (Fixed Landline)', carrierOrRange: `هاتف ثابت أردني (0${nat[0]})`, prefixSegment: nat.slice(0, 1), subscriberSegment: nat.slice(1) };
          return { lineType: 'دولي / خاص', carrierOrRange: 'نطاق أرقام الأردن (+962)', prefixSegment: p2, subscriberSegment: nat.slice(2) };
        },
      },
      {
        code: '965',
        name: 'الكويت (Kuwait)',
        timezone: 'Asia/Kuwait (UTC+03:00)',
        minNational: 8,
        maxNational: 8,
        localPrefix: '',
        classify: (nat) => {
          if (/^[569]/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: `مشغّل محمول كويتي (بادئة ${nat[0]})`, prefixSegment: nat.slice(0, 1), subscriberSegment: nat.slice(1) };
          if (/^2/.test(nat)) return { lineType: 'أرضي (Fixed Landline)', carrierOrRange: 'هاتف ثابت كويتي (2)', prefixSegment: '2', subscriberSegment: nat.slice(1) };
          return { lineType: 'دولي / خاص', carrierOrRange: 'نطاق أرقام الكويت (+965)', prefixSegment: nat.slice(0, 1), subscriberSegment: nat.slice(1) };
        },
      },
      {
        code: '974',
        name: 'قطر (Qatar)',
        timezone: 'Asia/Qatar (UTC+03:00)',
        minNational: 8,
        maxNational: 8,
        localPrefix: '',
        classify: (nat) => {
          if (/^[3567]/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: `مشغّل محمول قطري (بادئة ${nat[0]})`, prefixSegment: nat.slice(0, 2), subscriberSegment: nat.slice(2) };
          if (/^4/.test(nat)) return { lineType: 'أرضي (Fixed Landline)', carrierOrRange: 'هاتف ثابت قطري (4)', prefixSegment: '4', subscriberSegment: nat.slice(1) };
          return { lineType: 'دولي / خاص', carrierOrRange: 'نطاق أرقام قطر (+974)', prefixSegment: nat.slice(0, 2), subscriberSegment: nat.slice(2) };
        },
      },
      {
        code: '973',
        name: 'البحرين (Bahrain)',
        timezone: 'Asia/Bahrain (UTC+03:00)',
        minNational: 8,
        maxNational: 8,
        localPrefix: '',
        classify: (nat) => {
          if (/^[36]/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: `مشغّل محمول بحريني (${nat.slice(0, 2)})`, prefixSegment: nat.slice(0, 2), subscriberSegment: nat.slice(2) };
          if (/^1/.test(nat)) return { lineType: 'أرضي (Fixed Landline)', carrierOrRange: 'هاتف ثابت بحريني (1)', prefixSegment: '1', subscriberSegment: nat.slice(1) };
          return { lineType: 'دولي / خاص', carrierOrRange: 'نطاق أرقام البحرين (+973)', prefixSegment: nat.slice(0, 2), subscriberSegment: nat.slice(2) };
        },
      },
      {
        code: '968',
        name: 'سلطنة عُمان (Oman)',
        timezone: 'Asia/Muscat (UTC+04:00)',
        minNational: 8,
        maxNational: 8,
        localPrefix: '',
        classify: (nat) => {
          if (/^[79]/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: `مشغّل محمول عُماني (${nat.slice(0, 2)})`, prefixSegment: nat.slice(0, 2), subscriberSegment: nat.slice(2) };
          if (/^2/.test(nat)) return { lineType: 'أرضي (Fixed Landline)', carrierOrRange: 'هاتف ثابت عُماني (2)', prefixSegment: nat.slice(0, 2), subscriberSegment: nat.slice(2) };
          return { lineType: 'دولي / خاص', carrierOrRange: 'نطاق أرقام عُمان (+968)', prefixSegment: nat.slice(0, 2), subscriberSegment: nat.slice(2) };
        },
      },
      {
        code: '961',
        name: 'لبنان (Lebanon)',
        timezone: 'Asia/Beirut (UTC+02:00)',
        minNational: 7,
        maxNational: 8,
        localPrefix: '0',
        classify: (nat) => {
          if (/^(3|70|71|76|78|79|81)/.test(nat)) {
            const pref = nat.startsWith('3') ? '3' : nat.slice(0, 2);
            return { lineType: 'محمول (Mobile)', carrierOrRange: `مشغّل محمول لبناني (Alfa / Touch - 0${pref})`, prefixSegment: pref, subscriberSegment: nat.slice(pref.length) };
          }
          return { lineType: 'أرضي / خاص', carrierOrRange: 'هاتف ثابت لبناني', prefixSegment: nat.slice(0, 1), subscriberSegment: nat.slice(1) };
        },
      },
      {
        code: '963',
        name: 'سوريا (Syria)',
        timezone: 'Asia/Damascus (UTC+03:00)',
        minNational: 9,
        maxNational: 9,
        localPrefix: '0',
        classify: (nat) => {
          if (/^9/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: `مشغّل محمول سوري (بادئة 0${nat.slice(0, 2)})`, prefixSegment: nat.slice(0, 2), subscriberSegment: nat.slice(2) };
          return { lineType: 'أرضي (Fixed Landline)', carrierOrRange: `هاتف ثابت سوري (0${nat.slice(0, 2)})`, prefixSegment: nat.slice(0, 2), subscriberSegment: nat.slice(2) };
        },
      },
      {
        code: '882',
        name: 'شبكات دولية / VoIP / أقمار صناعية (ITU Shared)',
        timezone: 'UTC (نطاق دولي مشترك)',
        minNational: 6,
        maxNational: 12,
        localPrefix: '',
        classify: (nat) => ({
          lineType: 'دولي أو VoIP / أقمار صناعية',
          carrierOrRange: 'نطاق خدمات دولية خاصة (+882)',
          prefixSegment: nat.slice(0, 2),
          subscriberSegment: nat.slice(2),
        }),
      },
      {
        code: '883',
        name: 'شبكات دولية / VoIP عالمي (ITU Shared)',
        timezone: 'UTC (نطاق دولي مشترك)',
        minNational: 6,
        maxNational: 12,
        localPrefix: '',
        classify: (nat) => ({
          lineType: 'دولي أو VoIP',
          carrierOrRange: 'نطاق اتصالات دولية افتراضية (+883)',
          prefixSegment: nat.slice(0, 4),
          subscriberSegment: nat.slice(4),
        }),
      },
      {
        code: '20',
        name: 'مصر (Egypt)',
        timezone: 'Africa/Cairo (UTC+02:00)',
        minNational: 10,
        maxNational: 10,
        localPrefix: '0',
        classify: (nat) => {
          const p2 = nat.slice(0, 2);
          if (/^10/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: 'فودافون مصر (010)', prefixSegment: p2, subscriberSegment: nat.slice(2) };
          if (/^11/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: 'إي آند مصر / اتصالات (011)', prefixSegment: p2, subscriberSegment: nat.slice(2) };
          if (/^12/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: 'أورنج مصر (012)', prefixSegment: p2, subscriberSegment: nat.slice(2) };
          if (/^15/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: 'وي (WE - 015)', prefixSegment: p2, subscriberSegment: nat.slice(2) };
          return { lineType: 'أرضي (Fixed Landline)', carrierOrRange: `المصرية للاتصالات - ثابت (0${nat.slice(0, 1)})`, prefixSegment: nat.slice(0, 1), subscriberSegment: nat.slice(1) };
        },
      },
      {
        code: '90',
        name: 'تركيا (Turkey)',
        timezone: 'Europe/Istanbul (UTC+03:00)',
        minNational: 10,
        maxNational: 10,
        localPrefix: '0',
        classify: (nat) => {
          const p3 = nat.slice(0, 3);
          if (/^5/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: `مشغّل محمول تركي (0${p3})`, prefixSegment: p3, subscriberSegment: nat.slice(3) };
          return { lineType: 'أرضي (Fixed Landline)', carrierOrRange: `هاتف ثابت تركي (0${p3})`, prefixSegment: p3, subscriberSegment: nat.slice(3) };
        },
      },
      {
        code: '98',
        name: 'إيران (Iran)',
        timezone: 'Asia/Tehran (UTC+03:30)',
        minNational: 10,
        maxNational: 10,
        localPrefix: '0',
        classify: (nat) => {
          const p3 = nat.slice(0, 3);
          if (/^9/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: `مشغّل محمول إيراني (0${p3})`, prefixSegment: p3, subscriberSegment: nat.slice(3) };
          return { lineType: 'أرضي (Fixed Landline)', carrierOrRange: `هاتف ثابت إيراني (0${nat.slice(0, 2)})`, prefixSegment: nat.slice(0, 2), subscriberSegment: nat.slice(2) };
        },
      },
      {
        code: '44',
        name: 'المملكة المتحدة (UK)',
        timezone: 'Europe/London (UTC+00:00 / +01:00)',
        minNational: 10,
        maxNational: 10,
        localPrefix: '0',
        classify: (nat) => {
          const p4 = nat.slice(0, 4);
          if (/^7/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: `مشغّل محمول بريطاني (0${p4})`, prefixSegment: p4, subscriberSegment: nat.slice(4) };
          if (/^[12]/.test(nat)) return { lineType: 'أرضي (Fixed Landline)', carrierOrRange: `هاتف ثابت بريطاني (0${nat.slice(0, 2)})`, prefixSegment: nat.slice(0, 2), subscriberSegment: nat.slice(2) };
          return { lineType: 'دولي / خاص', carrierOrRange: 'نطاق أرقام المملكة المتحدة (+44)', prefixSegment: nat.slice(0, 3), subscriberSegment: nat.slice(3) };
        },
      },
      {
        code: '49',
        name: 'ألمانيا (Germany)',
        timezone: 'Europe/Berlin (UTC+01:00 / +02:00)',
        minNational: 10,
        maxNational: 11,
        localPrefix: '0',
        classify: (nat) => {
          if (/^1[567]/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: `مشغّل محمول ألماني (0${nat.slice(0, 3)})`, prefixSegment: nat.slice(0, 3), subscriberSegment: nat.slice(3) };
          return { lineType: 'أرضي / خاص', carrierOrRange: 'الشبكة الألمانية', prefixSegment: nat.slice(0, 3), subscriberSegment: nat.slice(3) };
        },
      },
      {
        code: '33',
        name: 'فرنسا (France)',
        timezone: 'Europe/Paris (UTC+01:00 / +02:00)',
        minNational: 9,
        maxNational: 9,
        localPrefix: '0',
        classify: (nat) => {
          if (/^[67]/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: `مشغّل محمول فرنسي (0${nat[0]})`, prefixSegment: nat.slice(0, 2), subscriberSegment: nat.slice(2) };
          return { lineType: 'أرضي (Fixed Landline)', carrierOrRange: `هاتف ثابت فرنسي (0${nat[0]})`, prefixSegment: nat.slice(0, 1), subscriberSegment: nat.slice(1) };
        },
      },
      {
        code: '91',
        name: 'الهند (India)',
        timezone: 'Asia/Kolkata (UTC+05:30)',
        minNational: 10,
        maxNational: 10,
        localPrefix: '0',
        classify: (nat) => {
          if (/^[6-9]/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: `مشغّل محمول هندي (${nat.slice(0, 4)})`, prefixSegment: nat.slice(0, 4), subscriberSegment: nat.slice(4) };
          return { lineType: 'أرضي / خاص', carrierOrRange: 'نطاق أرقام الهند (+91)', prefixSegment: nat.slice(0, 3), subscriberSegment: nat.slice(3) };
        },
      },
      {
        code: '86',
        name: 'الصين (China)',
        timezone: 'Asia/Shanghai (UTC+08:00)',
        minNational: 11,
        maxNational: 11,
        localPrefix: '0',
        classify: (nat) => {
          if (/^1/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: `مشغّل محمول صيني (${nat.slice(0, 3)})`, prefixSegment: nat.slice(0, 3), subscriberSegment: nat.slice(3) };
          return { lineType: 'أرضي / خاص', carrierOrRange: 'نطاق أرقام الصين (+86)', prefixSegment: nat.slice(0, 3), subscriberSegment: nat.slice(3) };
        },
      },
      {
        code: '1',
        name: 'الولايات المتحدة / كندا (NANP)',
        timezone: 'متعددة (UTC-05:00 إلى UTC-08:00)',
        minNational: 10,
        maxNational: 10,
        localPrefix: '1',
        classify: (nat) => {
          const area = nat.slice(0, 3);
          if (/^(800|888|877|866|855|844|833)/.test(nat)) {
            return { lineType: 'دولي أو VoIP / رقم مجاني', carrierOrRange: `رقم خدمات مجاني NANP (${area})`, prefixSegment: area, subscriberSegment: nat.slice(3) };
          }
          return { lineType: 'دولي (خط قياسي +1)', carrierOrRange: `كود منطقة NANP (${area || '—'})`, prefixSegment: area, subscriberSegment: nat.slice(3) };
        },
      },
      {
        code: '7',
        name: 'روسيا / كازاخستان',
        timezone: 'متعددة (MSK UTC+03:00 إلى +12:00)',
        minNational: 10,
        maxNational: 10,
        localPrefix: '8',
        classify: (nat) => {
          if (/^9/.test(nat)) return { lineType: 'محمول (Mobile)', carrierOrRange: `نطاق محمول (+7 ${nat.slice(0, 3)})`, prefixSegment: nat.slice(0, 3), subscriberSegment: nat.slice(3) };
          return { lineType: 'أرضي / خاص', carrierOrRange: `نطاق (+7 ${nat.slice(0, 3)})`, prefixSegment: nat.slice(0, 3), subscriberSegment: nat.slice(3) };
        },
      },
    ];

    const sortedCountries = [...COUNTRIES].sort((a, b) => b.code.length - a.code.length);
    const matchedCountry = sortedCountries.find((c) => e164Digits.startsWith(c.code));

    let countryCode = 'غير محدد';
    let rawCountryDigits = '';
    let countryName = 'غير محدد / خارج القائمة المعروفة';
    let countryTimezone = 'غير محددة';
    let nationalNumber = e164Digits;
    let localFormat = e164Digits || '—';
    let internationalDialFormat = e164Digits ? `00${e164Digits}` : '—';
    let lineType = 'غير محدد';
    let carrierOrRange = 'غير محدد';
    let prefixSegment = '—';
    let subscriberSegment = '—';
    let validityStatus: 'سليمة' | 'ناقصة' | 'زائدة' | 'غير صالحة' = 'غير صالحة';
    let validityDetail = '';

    if (hasInvalidChars || plusMisplaced || totalDigits === 0) {
      validityStatus = 'غير صالحة';
      validityDetail = 'يحتوي الإدخال على رموز غير رقمية أو تنسيق غير صالح.';
    } else if (totalDigits > 15) {
      validityStatus = 'زائدة';
      validityDetail = `عدد الخانات (${totalDigits}) يتجاوز الحد الأقصى القياسي الدولي E.164 (15 خانة).`;
    } else if (matchedCountry) {
      rawCountryDigits = matchedCountry.code;
      countryCode = `+${matchedCountry.code}`;
      countryName = matchedCountry.name;
      countryTimezone = matchedCountry.timezone;
      nationalNumber = e164Digits.slice(matchedCountry.code.length);
      localFormat = nationalNumber ? `${matchedCountry.localPrefix}${nationalNumber}` : '—';
      internationalDialFormat = e164Digits ? `00${e164Digits}` : '—';

      const classified = matchedCountry.classify(nationalNumber);
      lineType = classified.lineType;
      carrierOrRange = classified.carrierOrRange;
      prefixSegment = classified.prefixSegment || '—';
      subscriberSegment = classified.subscriberSegment || '—';

      if (matchedCountry.code === '964') {
        const isIqMobile = /^7/.test(nationalNumber);
        if (isIqMobile) {
          if (nationalNumber.length === 10) {
            validityStatus = 'سليمة';
            validityDetail = 'مطابق لطول رقم المحمول العراقي القياسي (10 خانات وطنية / 13 خانة دولية).';
          } else if (nationalNumber.length < 10) {
            validityStatus = 'ناقصة';
            validityDetail = `ناقص: المحمول العراقي يتكون من 10 خانات بعد +964 (الحالي: ${nationalNumber.length}).`;
          } else {
            validityStatus = 'زائدة';
            validityDetail = `زائد: المحمول العراقي يتكون من 10 خانات بعد +964 (الحالي: ${nationalNumber.length}).`;
          }
        } else {
          if (nationalNumber.length >= 8 && nationalNumber.length <= 9) {
            validityStatus = 'سليمة';
            validityDetail = 'مطابق لطول الخط الأرضي العراقي القياسي.';
          } else if (nationalNumber.length < 8) {
            validityStatus = 'ناقصة';
            validityDetail = `عدد الخانات الوطنية (${nationalNumber.length}) أقل من الحد القياسي.`;
          } else {
            validityStatus = 'زائدة';
            validityDetail = `عدد الخانات الوطنية (${nationalNumber.length}) يتجاوز الطول القياسي للخط الأرضي.`;
          }
        }
      } else {
        if (nationalNumber.length >= matchedCountry.minNational && nationalNumber.length <= matchedCountry.maxNational) {
          validityStatus = 'سليمة';
          validityDetail = `مطابق للطول القياسي للدولة (${nationalNumber.length} خانة وطنية).`;
        } else if (nationalNumber.length < matchedCountry.minNational) {
          validityStatus = 'ناقصة';
          validityDetail = `الرقم ناقص: المطلوب ${matchedCountry.minNational} خانات وطنية على الأقل (الحالي: ${nationalNumber.length}).`;
        } else {
          validityStatus = 'زائدة';
          validityDetail = `الرقم زائد: الحد الأقصى للدولة ${matchedCountry.maxNational} خانات وطنية (الحالي: ${nationalNumber.length}).`;
        }
      }
    } else {
      const genericPrefix = e164Digits.slice(0, Math.min(3, e164Digits.length));
      rawCountryDigits = genericPrefix;
      countryCode = genericPrefix ? `+${genericPrefix}...` : 'غير محدد';
      countryName = 'مفتاح دولة غير مدرج ضمن الجدول القياسي المحلي';
      countryTimezone = 'غير محددة';
      internationalDialFormat = e164Digits ? `00${e164Digits}` : '—';
      prefixSegment = genericPrefix || '—';
      subscriberSegment = e164Digits.slice(genericPrefix.length) || '—';
      lineType = totalDigits >= 7 && totalDigits <= 15 ? 'دولي (تنسيق عام E.164)' : 'غير محدد';
      carrierOrRange = 'يتطلب التحقق من مفتاح الدولة الرسمي';
      if (totalDigits < 7) {
        validityStatus = 'ناقصة';
        validityDetail = 'الرقم أقصر من الحد الأدنى الدولي (7 خانات).';
      } else {
        validityStatus = 'سليمة';
        validityDetail = `طول رقم دولي مقبول ضمن نطاق ITU-T E.164 (${totalDigits} خانة).`;
      }
    }

    // Check matches against user's Firestore records
    const searchTokens = Array.from(
      new Set(
        [
          e164Digits,
          normalizedE164,
          nationalNumber.length >= 7 ? nationalNumber : '',
          localFormat.length >= 7 ? localFormat : '',
        ].filter((t) => t && t.length >= 7)
      )
    );

    const firestoreMatchesRaw =
      searchTokens.length > 0
        ? firestorePhoneIndex.filter((rec) => {
            const digitsInRecord = rec.searchableText.replace(/\D/g, '');
            return searchTokens.some(
              (tok) =>
                rec.searchableText.includes(tok) ||
                (tok.replace(/\D/g, '').length >= 7 && digitsInRecord.includes(tok.replace(/\D/g, '')))
            );
          })
        : [];

    const sortedMatches = [...firestoreMatchesRaw].sort((a, b) => {
      const ta = a.createdAt ? new Date(a.createdAt).getTime() : 0;
      const tb = b.createdAt ? new Date(b.createdAt).getTime() : 0;
      return tb - ta;
    });

    const validTimestamps = sortedMatches
      .map((m) => m.createdAt)
      .filter((t): t is string => Boolean(t && !Number.isNaN(new Date(t).getTime())))
      .sort((a, b) => new Date(a).getTime() - new Date(b).getTime());

    const firstSeen = validTimestamps.length > 0 ? validTimestamps[0] : null;
    const lastSeen = validTimestamps.length > 0 ? validTimestamps[validTimestamps.length - 1] : null;
    const recordTypes = Array.from(new Set(sortedMatches.map((m) => m.recordType)));
    const linkedTargets = Array.from(
      new Set(sortedMatches.flatMap((m) => m.linkedUrls || []))
    ).slice(0, 8);

    return {
      raw,
      e164: normalizedE164 || '—',
      localFormat,
      internationalDialFormat,
      rawCountryDigits,
      countryCode,
      countryName,
      countryTimezone,
      totalDigits,
      nationalDigitsCount: nationalNumber.length,
      prefixSegment,
      subscriberSegment,
      validityStatus,
      validityDetail,
      lineType,
      carrierOrRange,
      firestoreMatches: sortedMatches,
      occurrencesCount: sortedMatches.length,
      firstSeen,
      lastSeen,
      recordTypes,
      linkedTargets,
    };
  }, [realPhoneInput, firestorePhoneIndex]);

  // Compute live Web Crypto SHA-256 fingerprint for current realPhoneInfo report
  React.useEffect(() => {
    let cancelled = false;
    const runHash = async () => {
      if (!realPhoneInfo) {
        setRealPhoneSha256('');
        setRealPhoneSealTime('');
        return;
      }
      const nowIso = new Date().toISOString();
      const canonical = JSON.stringify({
        e164: realPhoneInfo.e164,
        localFormat: realPhoneInfo.localFormat,
        internationalDialFormat: realPhoneInfo.internationalDialFormat,
        countryCode: realPhoneInfo.countryCode,
        countryName: realPhoneInfo.countryName,
        timezone: realPhoneInfo.countryTimezone,
        prefixSegment: realPhoneInfo.prefixSegment,
        subscriberSegment: realPhoneInfo.subscriberSegment,
        lineType: realPhoneInfo.lineType,
        carrierOrRange: realPhoneInfo.carrierOrRange,
        validityStatus: realPhoneInfo.validityStatus,
        occurrencesCount: realPhoneInfo.occurrencesCount,
      });
      const digest = await computeSha256(new TextEncoder().encode(canonical));
      if (!cancelled) {
        setRealPhoneSha256(digest);
        setRealPhoneSealTime(nowIso);
      }
    };
    void runHash();
    return () => {
      cancelled = true;
    };
  }, [realPhoneInfo]);

  const handleSavePhoneInfoToFirestore = async () => {
    if (!realPhoneInfo || realPhoneInfo.e164 === '—') {
      onNotify('يرجى إدخال رقم هاتف صالح أولاً قبل الحفظ.', 'warning');
      return;
    }
    if (!userUid) {
      onNotify('يجب تسجيل الدخول لحفظ نتيجة فحص الرقم وبصمة SHA-256 في Firestore.', 'warning');
      return;
    }
    setSavingPhoneInfo(true);
    try {
      const checkedAt = new Date().toISOString();
      const reportBody = {
        rawInput: realPhoneInfo.raw,
        e164: realPhoneInfo.e164,
        localFormat: realPhoneInfo.localFormat,
        internationalDialFormat: realPhoneInfo.internationalDialFormat,
        countryCode: realPhoneInfo.countryCode,
        countryName: realPhoneInfo.countryName,
        timezone: realPhoneInfo.countryTimezone,
        totalDigits: realPhoneInfo.totalDigits,
        nationalDigitsCount: realPhoneInfo.nationalDigitsCount,
        prefixSegment: realPhoneInfo.prefixSegment,
        subscriberSegment: realPhoneInfo.subscriberSegment,
        lineType: realPhoneInfo.lineType,
        carrierOrRange: realPhoneInfo.carrierOrRange,
        validityStatus: realPhoneInfo.validityStatus,
        occurrencesAtCheck: realPhoneInfo.occurrencesCount,
        linkedTargets: realPhoneInfo.linkedTargets,
        checkedAt,
      };
      const sha256 = await computeSha256(new TextEncoder().encode(JSON.stringify(reportBody)));
      const safeFileName = `فحص رقم: ${realPhoneInfo.e164}`.slice(0, 250);
      const payload = {
        userId: userUid,
        investigationId: currentInvestigationId || 'default_investigation',
        fileName: safeFileName,
        fileSize: JSON.stringify(reportBody).length,
        mimeType: 'application/json',
        sha256,
        storageStatus: 'cloud',
        analysis: {
          verdict: `${realPhoneInfo.countryName} · ${realPhoneInfo.lineType} (${realPhoneInfo.validityStatus})`,
          riskLevel: realPhoneInfo.occurrencesCount > 0 ? 'مرتفع' : 'منخفض',
          authenticityScore: realPhoneInfo.validityStatus === 'سليمة' ? 100 : 75,
          report: reportBody,
        },
        createdAt: checkedAt,
        updatedAt: checkedAt,
      };
      await addDoc(collection(db, 'evidence'), payload);
      setRealPhoneSha256(sha256);
      setRealPhoneSealTime(checkedAt);
      await loadUserFirestorePhoneIndex();
      onNotify('تم حفظ نتيجة فحص الرقم وبصمة SHA-256 في Firestore وتحديث سجل الارتباطات بنجاح.', 'success');
    } catch (err: any) {
      onNotify(`فشل حفظ سجل الرقم في Firestore: ${err?.message || 'خطأ'}`, 'error');
    } finally {
      setSavingPhoneInfo(false);
    }
  };

  const handleRunWaAnalysis = async () => {
    if (!waPhoneInput.trim() && !waMessageInput.trim() && !waLinkInput.trim()) {
      onNotify('يرجى إدخال رقم الهاتف أو نص رسالة واتساب أو رابط مرفق على الأقل.', 'warning');
      return;
    }
    setLoading(true);
    setWaAnalysisResult(null);

    try {
      const phone = waPhoneInput.trim();
      const msg = waMessageInput.trim();
      const explicitLink = waLinkInput.trim();

      // Auto-extract URL from message if explicit link wasn't entered
      const extractedUrls = msg.match(/https?:\/\/[^\s<>)"]+/gi) || [];
      const link = explicitLink || extractedUrls[0] || '';

      // 1. Structural International Phone Analysis (E.164 / Prefix matching)
      const cleanedDigits = phone.replace(/[^\d+]/g, '');
      const normalizedNumber = cleanedDigits.startsWith('00')
        ? `+${cleanedDigits.slice(2)}`
        : cleanedDigits.startsWith('07') && cleanedDigits.length === 11
        ? `+964${cleanedDigits.slice(1)}`
        : cleanedDigits.startsWith('+')
        ? cleanedDigits
        : cleanedDigits
        ? `+${cleanedDigits}`
        : '';

      const digitsOnly = normalizedNumber.replace(/\D/g, '');
      let country = 'غير محدد';
      let countryCode = '—';
      let lineType = 'غير محدد';
      let carrierHint = 'خط غير محدد';
      let isE164Valid = digitsOnly.length >= 8 && digitsOnly.length <= 15;

      if (normalizedNumber.startsWith('+964')) {
        country = 'العراق (IQ)';
        countryCode = '+964';
        const local = digitsOnly.slice(3);
        isE164Valid = local.length === 10 || local.length === 9;
        if (/^77/.test(local)) {
          lineType = 'خط هاتف نقال (Mobile)';
          carrierHint = 'آسياسيل (Asiacell - IQ)';
        } else if (/^78/.test(local)) {
          lineType = 'خط هاتف نقال (Mobile)';
          carrierHint = 'زين العراق (Zain Iraq - IQ)';
        } else if (/^75/.test(local)) {
          lineType = 'خط هاتف نقال (Mobile)';
          carrierHint = 'كورك تيليكوم (Korek Telecom - IQ)';
        } else if (/^79/.test(local)) {
          lineType = 'خط هاتف نقال (Mobile)';
          carrierHint = 'زين / أثير العراق (IQ)';
        } else if (/^76/.test(local)) {
          lineType = 'خط نقال / خدمة محلية (Mobile)';
          carrierHint = 'موبايل / خدمة عراقية';
        } else if (/^(1|30|31|32|33|34|36|40|42|43|50|53|60|62|66)/.test(local)) {
          lineType = 'هاتف أرضي ثابت (Fixed Landline)';
          carrierHint = 'الشبكة الأرضية العراقية';
        } else {
          lineType = 'هيكل غير قياسي أو رقم خاص';
          carrierHint = 'نطاق أرقام عراقية (+964)';
        }
      } else if (normalizedNumber.startsWith('+966')) {
        country = 'المملكة العربية السعودية (SA)';
        countryCode = '+966';
        lineType = digitsOnly.slice(3).startsWith('5') ? 'خط هاتف نقال (Mobile)' : 'أرضي / خاص';
        carrierHint = 'شبكة اتصالات سعودية (+966)';
      } else if (normalizedNumber.startsWith('+971')) {
        country = 'الإمارات العربية المتحدة (AE)';
        countryCode = '+971';
        lineType = digitsOnly.slice(3).startsWith('5') ? 'خط هاتف نقال (Mobile)' : 'أرضي / خاص';
        carrierHint = 'شبكة اتصالات إماراتية (+971)';
      } else if (normalizedNumber.startsWith('+962')) {
        country = 'الأردن (JO)';
        countryCode = '+962';
        lineType = digitsOnly.slice(3).startsWith('7') ? 'خط هاتف نقال (Mobile)' : 'أرضي / خاص';
        carrierHint = 'شبكة اتصالات أردنية (+962)';
      } else if (normalizedNumber.startsWith('+20')) {
        country = 'مصر (EG)';
        countryCode = '+20';
        lineType = digitsOnly.slice(2).startsWith('1') ? 'خط هاتف نقال (Mobile)' : 'أرضي / خاص';
        carrierHint = 'شبكة اتصالات مصرية (+20)';
      } else if (normalizedNumber.startsWith('+90')) {
        country = 'تركيا (TR)';
        countryCode = '+90';
        lineType = digitsOnly.slice(2).startsWith('5') ? 'خط هاتف نقال (Mobile)' : 'أرضي / خاص';
        carrierHint = 'شبكة اتصالات تركية (+90)';
      } else if (normalizedNumber.startsWith('+44')) {
        country = 'المملكة المتحدة (UK)';
        countryCode = '+44';
        lineType = digitsOnly.slice(2).startsWith('7') ? 'خط هاتف نقال (Mobile)' : 'أرضي / خاص';
        carrierHint = 'شبكة اتصالات بريطانية (+44)';
      } else if (normalizedNumber.startsWith('+1')) {
        country = 'الولايات المتحدة / كندا (NANP)';
        countryCode = '+1';
        lineType = 'خط دولي (+1)';
        carrierHint = 'أمريكا الشمالية (+1)';
      } else if (normalizedNumber) {
        const prefixMatch = normalizedNumber.match(/^\+(\d{1,3})/);
        countryCode = prefixMatch ? `+${prefixMatch[1]}` : '—';
        country = 'رقم دولي خارجي';
        lineType = isE164Valid ? 'صيغة دولية قياسية (E.164)' : 'طول أو صيغة غير قياسية';
        carrierHint = `مفتاح دولة ${countryCode}`;
      }

      // 2. Social Engineering & WhatsApp Fraud Indicator Analysis
      const flags: string[] = [];
      const lowerMsg = msg.toLowerCase();
      if (/جائزة|مبروك|ربحت|سحب|منحة|هدية|prize|win|congrats|lottery|gift/i.test(lowerMsg)) {
        flags.push('إغراء بجوائز أو منح مالية وهمية');
      }
      if (/رصيد|بطاقة|تحويل|زين كاش|zaincash|كي كارد|qicard|ماستر|فيزا|pay|money|cash|دينار|دولار/i.test(lowerMsg)) {
        flags.push('استدراج لتحويل أموال أو طلب بيانات بطاقات/محافظ إلكترونية');
      }
      if (/otp|رمز|كود|تأكيد|تفعيل|password|كلمة السر|pin|verification/i.test(lowerMsg)) {
        flags.push('محاولة سرقة رمز التحقق الثنائي (OTP / Account Takeover)');
      }
      if (/حظر|ايقاف|إيقاف|تجميد|مهلة|فوراً|عاجل|تحذير|البنك|المركزي|حكومي|الوزارة|official|urgent|suspend/i.test(lowerMsg)) {
        flags.push('أسلوب الضغط النفسي والاستعجال أو انتحال صفة رسمية/مصرفية');
      }
      if (/ابتزاز|فضيحة|نشر|صور|فيديو|تهديد|دفع مقابل/i.test(lowerMsg)) {
        flags.push('مؤشرات تهديد أو ابتزاز رقمي مباشر');
      }

      // 3. Attached Link Structural & DoH DNS Inspection
      let linkInspection: any = null;
      if (link) {
        flags.push('وجود رابط خارجي مرفق يتطلب تحققاً أمنياً');
        let parsedUrl: URL | null = null;
        try {
          parsedUrl = new URL(link.startsWith('http') ? link : `https://${link}`);
        } catch {
          parsedUrl = null;
        }

        const hostname = parsedUrl?.hostname?.toLowerCase() || link.split('/')[0].toLowerCase();
        const protocol = parsedUrl?.protocol || 'unknown';
        const isHttps = protocol === 'https:';
        const isPunycode = hostname.includes('xn--');
        const isIpHost = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname);
        const shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'cutt.ly', 'rb.gy', 'is.gd', 'ow.ly', 'goo.gl', 'shorturl.at'];
        const isShortener = shorteners.some(s => hostname === s || hostname.endsWith(`.${s}`));
        const brandImpersonation = ['cbi', 'moi', 'pmo', 'moit', 'zain', 'qicard', 'rafidain', 'asiacell', 'whatsapp'].some(b => hostname.includes(b)) && !hostname.endsWith('.gov.iq') && hostname !== 'whatsapp.com' && hostname !== 'wa.me';

        if (!isHttps && protocol !== 'unknown') flags.push('الرابط المرفق يستخدم بروتوكولاً غير مشفر (HTTP)');
        if (isShortener) flags.push(`الرابط يستخدم خدمة اختصار روابط لإخفاء الوجهة (${hostname})`);
        if (isPunycode) flags.push('الرابط يحتوي على ترميز Punycode (احتمال هجوم Homograph)');
        if (isIpHost) flags.push('الرابط يشير إلى عنوان IP مباشر بدلاً من نطاق رسمي');
        if (brandImpersonation) flags.push(`اشتباه انتحال اسم جهة أو خدمة في نطاق الرابط (${hostname})`);

        // Real DoH Lookup (Google DoH -> Cloudflare DoH fallback)
        let dohProvider = 'dns.google';
        let dnsAnswers: Array<{ data: string; TTL: number }> = [];
        if (hostname && !isIpHost) {
          try {
            const gRes = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(hostname)}&type=A`);
            if (gRes.ok) {
              const gJson = await gRes.json();
              if (Array.isArray(gJson?.Answer) && gJson.Answer.length > 0) {
                dnsAnswers = gJson.Answer.map((a: any) => ({ data: String(a.data), TTL: Number(a.TTL || 0) }));
              }
            }
          } catch {
            // fallback below
          }
          if (dnsAnswers.length === 0) {
            try {
              dohProvider = 'cloudflare-dns.com';
              const cfRes = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=A`, {
                headers: { Accept: 'application/dns-json' },
              });
              if (cfRes.ok) {
                const cfJson = await cfRes.json();
                if (Array.isArray(cfJson?.Answer) && cfJson.Answer.length > 0) {
                  dnsAnswers = cfJson.Answer.map((a: any) => ({ data: String(a.data), TTL: Number(a.TTL || 0) }));
                }
              }
            } catch {
              // keep empty
            }
          }
        }

        linkInspection = {
          rawUrl: link,
          hostname: hostname || '—',
          protocol,
          isHttps,
          paramsCount: parsedUrl ? Array.from(parsedUrl.searchParams.keys()).length : 0,
          isPunycode,
          isShortener,
          isIpHost,
          brandImpersonation,
          dohProvider,
          dnsAnswers,
        };
      }

      const riskLevel = flags.length >= 2 ? 'حرج' : flags.length === 1 ? 'مرتفع' : 'منخفض';
      const verdict =
        flags.length >= 2
          ? 'اشتباه احتيال أو انتحال مرتفع عبر واتساب'
          : flags.length === 1
          ? 'مؤشر تنبيه يتطلب الحذر والتحقق'
          : 'لم تُرصد مؤشرات احتيال نصية ظاهرة (تحليل بنية فقط)';

      const checkedAt = new Date().toISOString();
      const sealPayload = JSON.stringify({
        phone: normalizedNumber || phone,
        msg,
        link,
        checkedAt,
      });
      const sha256Seal = await computeSha256(new TextEncoder().encode(sealPayload));

      setWaAnalysisResult({
        phoneInfo: {
          raw: phone || 'غير مدخل',
          formatted: normalizedNumber || phone || 'غير متاح',
          country,
          countryCode,
          lineType,
          carrierHint,
          digitsCount: digitsOnly.length,
          isE164Valid: phone ? isE164Valid : null,
        },
        socialEngineeringFlags: flags,
        linkInspection,
        riskLevel,
        verdict,
        messageContent: msg,
        linkAnalyzed: link,
        sha256Seal,
        checkedAt,
      });
      onNotify('تم إتمام تحليل بلاغ واتساب والهاتف وبنية الرابط عبر DoH بنجاح.', 'success');
    } catch (err: any) {
      onNotify(`فشل تحليل بلاغ واتساب: ${err?.message || 'خطأ غير معروف'}`, 'error');
    } finally {
      setLoading(false);
    }
  };

  const handleSaveWaIncident = async (resultObj: any) => {
    if (!userUid) {
      onNotify('يجب تسجيل الدخول لحفظ الحادثة في Firestore.', 'warning');
      return;
    }
    setSavingWa(true);
    try {
      const safeTitle = `حادثة واتساب: ${resultObj.phoneInfo.formatted || 'بدون رقم'}`.slice(0, 250);
      const payload = {
        userId: userUid,
        investigationId: currentInvestigationId || 'default_investigation',
        fileName: safeTitle,
        fileSize: JSON.stringify(resultObj).length,
        mimeType: 'application/json',
        sha256: resultObj.sha256Seal,
        storageStatus: 'cloud',
        analysis: {
          verdict: resultObj.verdict,
          riskLevel: resultObj.riskLevel,
          authenticityScore: 95,
          report: resultObj,
        },
        createdAt: resultObj.checkedAt || new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      };

      await addDoc(collection(db, 'evidence'), payload);
      onNotify('تم حفظ تقرير حادثة واتساب وبصمة SHA-256 كدليل موثق في Firestore بنجاح.', 'success');
    } catch (err: any) {
      onNotify(`فشل الحفظ في قاعدة البيانات: ${err?.message || 'خطأ'}`, 'error');
    } finally {
      setSavingWa(false);
    }
  };

  // Helper for SHA-256 hash via Web Crypto API
  const computeSha256 = async (data: ArrayBuffer | Uint8Array): Promise<string> => {
    const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
    const ab = bytes.buffer.byteLength === bytes.byteLength ? bytes.buffer : bytes.slice().buffer;
    const hashBuffer = await crypto.subtle.digest('SHA-256', ab as ArrayBuffer);
    return Array.from(new Uint8Array(hashBuffer))
      .map(b => b.toString(16).padStart(2, '0'))
      .join('');
  };

  // --- 1. Iraqi Phishing & Homograph Detector ---
  const handleRunPhishingCheck = async (overrideInput?: string) => {
    const raw = (typeof overrideInput === 'string' ? overrideInput : phishInput).trim();
    if (!raw) {
      onNotify('يرجى إدخال رابط أو نطاق للفحص.', 'warning');
      return;
    }
    setLoading(true);
    setPhishResult(null);

    try {
      let domain = raw;
      try {
        const parsedUrl = new URL(raw.startsWith('http') ? raw : `https://${raw}`);
        domain = parsedUrl.hostname;
      } catch {
        domain = raw.split('/')[0];
      }

      const officialIraqiEntities = [
        { name: 'رئاسة الوزراء العراقية', domain: 'pmo.gov.iq' },
        { name: 'البنك المركزي العراقي', domain: 'cbi.iq' },
        { name: 'وزارة التعليم العالي والبحث العلمي', domain: 'mohesr.gov.iq' },
        { name: 'وزارة التربية', domain: 'moedu.gov.iq' },
        { name: 'بوابة أمانة بغداد', domain: 'baghdad.gov.iq' },
        { name: 'وزارة الداخلية العراقية', domain: 'moi.gov.iq' },
        { name: 'وزارة الاتصالات', domain: 'moc.gov.iq' },
        { name: 'هيئة الاعلام والاتصالات', domain: 'cmc.iq' },
        { name: 'وزارة الصناعة والمعادن', domain: 'moit.gov.iq' },
      ];

      // Check Punycode / Homograph (xn--)
      const isPunycode = domain.includes('xn--');
      const isExactOfficial = officialIraqiEntities.some(e => e.domain === domain.toLowerCase());
      const matchedOfficial = officialIraqiEntities.find(e => e.domain === domain.toLowerCase());
      
      // Levenshtein distance check against official domains
      let closestOfficial = officialIraqiEntities[0];
      let minDistance = 999;

      for (const ent of officialIraqiEntities) {
        const d = levenshtein(domain.toLowerCase(), ent.domain);
        if (d < minDistance) {
          minDistance = d;
          closestOfficial = ent;
        }
      }

      const isIraqiTld = domain.endsWith('.iq') || domain.endsWith('.gov.iq') || domain.endsWith('.edu.iq') || domain.endsWith('.com.iq');

      // Keyword Brand Impersonation check
      const brandKeywords = ['cbi', 'moi', 'pmo', 'moit', 'zain', 'qicard', 'rafidain', 'mohesr', 'moedu', 'baghdad', 'korek', 'asiacell'];
      const deceitKeywords = ['secure', 'login', 'verify', 'update', 'auth', 'portal', 'pay', 'claim', 'bank', 'official', 'support', 'acc', 'account', 'admin', 'service'];

      const lowerDomain = domain.toLowerCase();
      const hasBrand = brandKeywords.some(b => lowerDomain.includes(b));
      const hasDeceit = deceitKeywords.some(d => lowerDomain.includes(d));
      const isBrandImpersonation = !isExactOfficial && hasBrand && hasDeceit;

      let riskVerdict = '';
      let riskLevel = 'منخفض';

      if (isExactOfficial && matchedOfficial) {
        riskVerdict = `نطاق رسمي عراقي موثوق ضمن القائمة الرسمية (${matchedOfficial.name})`;
        riskLevel = 'آمن';
      } else if (!isExactOfficial && (isPunycode || isBrandImpersonation)) {
        riskVerdict = isPunycode
          ? `اشتباه انتحال عالي الخطورة (Punycode Homograph Spoofing) - استخدام ترميز احتيالي خبيث`
          : `اشتباه انتحال وتصيد مرتفع (حرج) - يحتوي على علامة جهة رسمية أو علامة تجارية عراقية مع كلمة خادعة`;
        riskLevel = 'حرج';
      } else if (!isExactOfficial && minDistance <= 2 && isIraqiTld) {
        riskVerdict = `اشتباه انتحال واصطياد (Typosquatting) قريب جداً من النطاق الرسمي: ${closestOfficial.domain} (مسافة Levenshtein = ${minDistance})`;
        riskLevel = 'حرج';
      } else if (!isExactOfficial && minDistance <= 4 && isIraqiTld) {
        riskVerdict = `تشابه متوسط مع جهة رسمية (${closestOfficial.domain}) - مسافة Levenshtein = ${minDistance}`;
        riskLevel = 'متوسط';
      } else if (isIraqiTld) {
        riskVerdict = 'نطاق عراقي (.iq) غير مدرج ضمن القائمة الرسمية العليا - تشابه منخفض';
        riskLevel = 'منخفض';
      } else {
        riskVerdict = 'نطاق خارجي أو عام - تشابه منخفض';
        riskLevel = 'منخفض';
      }

      // Real DoH lookup (Google -> Cloudflare fallback)
      let dohRecord = null;
      try {
        const dohRes = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=A`);
        if (dohRes.ok) {
          const json = await dohRes.json();
          if (json?.Answer && json.Answer.length > 0) {
            dohRecord = json;
          }
        }
      } catch {}

      if (!dohRecord || !dohRecord.Answer || dohRecord.Answer.length === 0) {
        try {
          const cfRes = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=A`, {
            headers: { 'Accept': 'application/dns-json' }
          });
          if (cfRes.ok) {
            const json = await cfRes.json();
            if (json?.Answer && json.Answer.length > 0) {
              dohRecord = json;
            }
          }
        } catch {}
      }

      setPhishResult({
        domain,
        isPunycode,
        isExactOfficial,
        matchedOfficial,
        closestMatch: closestOfficial,
        levenshteinDistance: minDistance,
        riskVerdict,
        riskLevel,
        dohRecord,
        checkedAt: new Date().toISOString(),
      });
      onNotify('تم إتمام فحص التصيد والانتحال العراقي بنجاح.', 'success');
    } catch (err: any) {
      onNotify(`فشل تحليل النطاق: ${err?.message || 'خطأ شبكة'}`, 'error');
    } finally {
      setLoading(false);
    }
  };

  // Simple Levenshtein distance
  const levenshtein = (a: string, b: string): number => {
    const matrix = Array.from({ length: a.length + 1 }, () => Array(b.length + 1).fill(0));
    for (let i = 0; i <= a.length; i++) matrix[i][0] = i;
    for (let j = 0; j <= b.length; j++) matrix[0][j] = j;
    for (let i = 1; i <= a.length; i++) {
      for (let j = 1; j <= b.length; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        matrix[i][j] = Math.min(
          matrix[i - 1][j] + 1,
          matrix[i][j - 1] + 1,
          matrix[i - 1][j - 1] + cost
        );
      }
    }
    return matrix[a.length][b.length];
  };

  // --- 2. Iraqi ISP & ASN Lookup ---
  const handleRunAsnLookup = async (overrideInput?: string) => {
    const queryStr = (typeof overrideInput === 'string' ? overrideInput : asnInput).trim();
    const query = queryStr;
    if (!query) {
      onNotify('يرجى إدخال عنوان IP أو نطاق للاستعلام.', 'warning');
      return;
    }
    setLoading(true);
    setAsnResult(null);

    try {
      let targetIp = query;
      if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(query)) {
        // Resolve via DoH first
        const res = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(query)}&type=A`);
        const json = await res.json();
        const ans = json?.Answer?.find((a: any) => a.type === 1);
        if (ans?.data) {
          targetIp = ans.data;
        }
      }

      const geoRes = await fetch(`https://ipwho.is/${encodeURIComponent(targetIp)}`);
      const geoData = await geoRes.json();

      // Fetch full DNS records (A, AAAA, MX, NS, TXT)
      const lookupDomain = /^\d{1,3}(\.\d{1,3}){3}$/.test(query) ? targetIp : query;
      const [aRes, mxRes, nsRes, txtRes] = await Promise.all([
        fetch(`https://dns.google/resolve?name=${encodeURIComponent(lookupDomain)}&type=A`).then(r => r.json()).catch(() => null),
        fetch(`https://dns.google/resolve?name=${encodeURIComponent(lookupDomain)}&type=MX`).then(r => r.json()).catch(() => null),
        fetch(`https://dns.google/resolve?name=${encodeURIComponent(lookupDomain)}&type=NS`).then(r => r.json()).catch(() => null),
        fetch(`https://dns.google/resolve?name=${encodeURIComponent(lookupDomain)}&type=TXT`).then(r => r.json()).catch(() => null),
      ]);

      const asnNum = geoData?.connection?.asn || '—';
      const ispName = geoData?.connection?.isp || geoData?.connection?.org || '—';
      const countryCode = geoData?.country_code || '—';
      const isIraqiNetwork = countryCode === 'IQ' || /iraq|asiacell|zain|earthlink|korek|itc/i.test(ispName);

      setAsnResult({
        query,
        targetIp,
        geo: geoData,
        asnNum,
        ispName,
        countryCode,
        isIraqiNetwork,
        dnsRecords: {
          a: aRes?.Answer || [],
          mx: mxRes?.Answer || [],
          ns: nsRes?.Answer || [],
          txt: txtRes?.Answer || [],
        },
        checkedAt: new Date().toISOString(),
      });
      onNotify('تم إتمام استعلام المزود والـ ASN وسجلات DNS بنجاح.', 'success');
    } catch (err: any) {
      onNotify(`فشل استعلام الـ ASN: ${err?.message || 'خطأ في الشبكة'}`, 'error');
    } finally {
      setLoading(false);
    }
  };

  // --- 3. Iraqi Domain Security Auditor ---
  const handleRunDomainAuditor = async (overrideDomain?: string) => {
    const domain = (typeof overrideDomain === 'string' ? overrideDomain : auditDomainInput).trim().toLowerCase();
    if (!domain) {
      onNotify('يرجى إدخال نطاق عراقي للفحص الأمني.', 'warning');
      return;
    }
    setLoading(true);
    setAuditResult(null);

    try {
      const [txtRes, dmarcRes, soaRes, nsRes] = await Promise.all([
        fetch(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=TXT`).then(r => r.json()).catch(() => null),
        fetch(`https://dns.google/resolve?name=_dmarc.${encodeURIComponent(domain)}&type=TXT`).then(r => r.json()).catch(() => null),
        fetch(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=SOA`).then(r => r.json()).catch(() => null),
        fetch(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=NS`).then(r => r.json()).catch(() => null),
      ]);

      const txtAnswers = txtRes?.Answer || [];
      const dmarcAnswers = dmarcRes?.Answer || [];

      // Check SPF
      const spfRecord = txtAnswers.find((a: any) => /v=spf1/i.test(a.data));
      // Check DMARC
      const dmarcRecord = dmarcAnswers.find((a: any) => /v=DMARC1/i.test(a.data));

      let score = 40;
      const findings: string[] = [];
      let existsSpf = false;
      let existsDmarc = false;

      if (spfRecord) {
        score += 30;
        existsSpf = true;
        findings.push('سجل حماية البريد (SPF) مفعل وصحيح.');
      } else {
        findings.push('تحذير: لم يُعثر على سجل SPF لحماية النطاق من تزوير البريد.');
      }

      if (dmarcRecord) {
        score += 30;
        existsDmarc = true;
        findings.push('سجل السياسات والمصادقة (DMARC) مفعل.');
      } else {
        findings.push('تحذير: لم يُعثر على سجل DMARC (_dmarc). النطاق عرضة لهجمات انتحال الهوية البريدية.');
      }

      setAuditResult({
        domain,
        score,
        spfRecord: spfRecord?.data || null,
        dmarcRecord: dmarcRecord?.data || null,
        nsRecords: nsRes?.Answer || [],
        soaRecord: soaRes?.Answer?.[0]?.data || null,
        findings,
        auditedAt: new Date().toISOString(),
      });
      onNotify('تم إتمام مدقق أمان النطاق بنجاح.', 'success');
    } catch (err: any) {
      onNotify(`فشل التدقيق الأمني: ${err?.message || 'خطأ في جلب السجلات'}`, 'error');
    } finally {
      setLoading(false);
    }
  };

  // --- 4. Extortion Evidence Kit ---
  const handleSaveExtortionReport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!extortTitle.trim() || !extortTarget.trim()) {
      onNotify('يرجى إدخال عنوان البلاغ وجهة الابتزاز المستهدفة.', 'warning');
      return;
    }
    if (!userUid) {
      onNotify('يجب تسجيل الدخول لحفظ البلاغات والأدلة الرقمية في Firestore.', 'warning');
      return;
    }

    setSaving(true);
    try {
      const processedFiles = [];
      for (const file of extortFiles) {
        const buf = await file.arrayBuffer();
        const sha256 = await computeSha256(buf);
        processedFiles.push({
          fileName: file.name,
          fileSize: file.size,
          mimeType: file.type || 'application/octet-stream',
          sha256,
        });
      }

      const reportPayload = {
        userId: userUid,
        investigationId: currentInvestigationId || 'default_investigation',
        title: extortTitle.trim(),
        targetIdentifier: extortTarget.trim(),
        severity: extortSeverity,
        notes: extortNotes.trim(),
        attachments: processedFiles,
        createdAt: new Date().toISOString(),
        status: 'active_report',
      };

      const docRef = await addDoc(collection(db, 'extortion_reports'), reportPayload);
      
      // Also save as evidence in Firestore if investigation is active
      await addDoc(collection(db, 'evidence'), {
        userId: userUid,
        investigationId: currentInvestigationId || 'default_investigation',
        fileName: `بلاغ ابتزاز: ${extortTitle}`,
        fileSize: JSON.stringify(reportPayload).length,
        mimeType: 'application/json',
        sha256: processedFiles[0]?.sha256 || (await computeSha256(new TextEncoder().encode(extortTitle))),
        storageStatus: 'cloud',
        analysis: {
          verdict: `بلاغ ابتزاز رقمي موثق - خطورة ${extortSeverity}`,
          riskLevel: extortSeverity,
          authenticityScore: 95,
          report: reportPayload,
        },
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      });

      setSubmittedExtortions(prev => [{ id: docRef.id, ...reportPayload }, ...prev]);
      onNotify('تم توثيق بلاغ الابتزاز الرقمي وحفظ الأدلة في Firestore بنجاح.', 'success');
      
      setExtortTitle('');
      setExtortTarget('');
      setExtortNotes('');
      setExtortFiles([]);
    } catch (err: any) {
      onNotify(`فشل حفظ البلاغ في قاعدة البيانات: ${err?.message || 'خطأ غير معروف'}`, 'error');
    } finally {
      setSaving(false);
    }
  };

  const exportExtortionJson = (item: any) => {
    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(item, null, 2));
    const dlAnchor = document.createElement('a');
    dlAnchor.setAttribute('href', dataStr);
    dlAnchor.setAttribute('download', `iq_extortion_report_${item.id || 'export'}.json`);
    document.body.appendChild(dlAnchor);
    dlAnchor.click();
    dlAnchor.remove();
  };

  return (
    <div className="space-y-6 pb-12" dir="rtl">
      {/* Header Banner */}
      <div className="bg-gradient-to-l from-gray-900 via-indigo-950 to-gray-900 border border-indigo-900/50 rounded-2xl p-6 shadow-2xl relative overflow-hidden">
        <div className="absolute top-0 left-0 w-96 h-96 bg-indigo-500/10 rounded-full blur-3xl pointer-events-none"></div>
        <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4 relative z-10">
          <div>
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-indigo-500/20 border border-indigo-500/30 text-indigo-300 text-xs font-mono mb-3">
              <ShieldCheck className="w-3.5 h-3.5 text-indigo-400" />
              مركز الأمن السيبراني العراقي (IQ Cyber Defense Center)
            </div>
            <h1 className="text-2xl font-bold text-white tracking-wide">المنظومة الوطنية المتقدمة للرصد والحماية السيبرانية</h1>
            <p className="text-gray-300 text-sm mt-1 max-w-3xl">
              أدوات وطنية حقيقية متكاملة تفحص النطاقات العراقية الرسمية، تكشف هجمات الانتحال والتصيد (Homograph)، تفحص مزودي الخدمة ومسارات الـ ASN، تدقق حماية النطاقات (SPF/DMARC)، وتوثق بلاغات الابتزاز الرقمي بختم SHA-256 وربط مباشر بـ Firestore.
            </p>
          </div>
        </div>

        {/* Navigation Tabs */}
        <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-2 mt-6">
          <button
            onClick={() => setActiveTab('phishing')}
            className={`flex items-center justify-center gap-2 px-3 py-3 rounded-xl text-xs font-medium transition-all cursor-pointer ${
              activeTab === 'phishing'
                ? 'bg-indigo-600 text-white shadow-lg shadow-indigo-600/30 border border-indigo-500'
                : 'bg-gray-900/80 text-gray-300 hover:bg-gray-900 border border-gray-800'
            }`}
          >
            <ShieldAlert className="w-4 h-4 shrink-0" />
            <span className="truncate">كاشف التصيد والانتحال</span>
          </button>
          <button
            onClick={() => setActiveTab('asn')}
            className={`flex items-center justify-center gap-2 px-3 py-3 rounded-xl text-xs font-medium transition-all cursor-pointer ${
              activeTab === 'asn'
                ? 'bg-indigo-600 text-white shadow-lg shadow-indigo-600/30 border border-indigo-500'
                : 'bg-gray-900/80 text-gray-300 hover:bg-gray-900 border border-gray-800'
            }`}
          >
            <Server className="w-4 h-4 shrink-0" />
            <span className="truncate">فاحص المزود والـ ASN</span>
          </button>
          <button
            onClick={() => setActiveTab('auditor')}
            className={`flex items-center justify-center gap-2 px-3 py-3 rounded-xl text-xs font-medium transition-all cursor-pointer ${
              activeTab === 'auditor'
                ? 'bg-indigo-600 text-white shadow-lg shadow-indigo-600/30 border border-indigo-500'
                : 'bg-gray-900/80 text-gray-300 hover:bg-gray-900 border border-gray-800'
            }`}
          >
            <Lock className="w-4 h-4 shrink-0" />
            <span className="truncate">مدقق النطاقات العراقية</span>
          </button>
          <button
            onClick={() => setActiveTab('extortion')}
            className={`flex items-center justify-center gap-2 px-3 py-3 rounded-xl text-xs font-medium transition-all cursor-pointer ${
              activeTab === 'extortion'
                ? 'bg-indigo-600 text-white shadow-lg shadow-indigo-600/30 border border-indigo-500'
                : 'bg-gray-900/80 text-gray-300 hover:bg-gray-900 border border-gray-800'
            }`}
          >
            <FileText className="w-4 h-4 shrink-0" />
            <span className="truncate">بلاغات الابتزاز الرقمي</span>
          </button>
          <button
            onClick={() => setActiveTab('whatsapp')}
            className={`flex items-center justify-center gap-2 px-3 py-3 rounded-xl text-xs font-medium transition-all cursor-pointer ${
              activeTab === 'whatsapp'
                ? 'bg-indigo-600 text-white shadow-lg shadow-indigo-600/30 border border-indigo-500'
                : 'bg-gray-900/80 text-gray-300 hover:bg-gray-900 border border-gray-800'
            }`}
          >
            <Smartphone className="w-4 h-4 shrink-0" />
            <span className="truncate">محلل بلاغات واتساب</span>
          </button>
          <button
            onClick={() => setActiveTab('phone_info')}
            className={`flex items-center justify-center gap-2 px-3 py-3 rounded-xl text-xs font-medium transition-all cursor-pointer ${
              activeTab === 'phone_info'
                ? 'bg-indigo-600 text-white shadow-lg shadow-indigo-600/30 border border-indigo-500'
                : 'bg-gray-900/80 text-gray-300 hover:bg-gray-900 border border-gray-800'
            }`}
          >
            <Phone className="w-4 h-4 shrink-0" />
            <span className="truncate">معلومات الرقم الحقيقية</span>
          </button>
        </div>
      </div>

      {/* --- TAB 1: IQ Phishing & Homograph Detector --- */}
      {activeTab === 'phishing' && (
        <div className="bg-gray-900 border border-gray-800 rounded-2xl p-6 shadow-xl space-y-6">
          <div className="flex items-center gap-3">
            <div className="p-3 bg-red-500/10 border border-red-500/20 rounded-xl text-red-400">
              <ShieldAlert className="w-6 h-6" />
            </div>
            <div>
              <h3 className="text-lg font-bold text-white">كاشف التصيد والانتحال العراقي (IQ Homograph & Phishing Detector)</h3>
              <p className="text-gray-400 text-xs">فحص الروابط والنطاقات ومقارنتها بقائمة الجهات العراقية الرسمية باستخدام مسافة Levenshtein وتشفير Punycode</p>
            </div>
          </div>

          <div className="space-y-4">
            <div className="flex gap-2">
              <input
                type="text"
                value={phishInput}
                onChange={(e) => setPhishInput(e.target.value)}
                placeholder="أدخل الرابط أو النطاق المشبوه (مثال: pmo.gov.iq أو cbi-secure.iq)..."
                className="flex-1 bg-gray-950 border border-gray-700 rounded-xl px-4 py-3 text-sm text-white placeholder-gray-500 focus:outline-none focus:border-indigo-500 font-mono"
                dir="ltr"
              />
              <button
                onClick={() => void handleRunPhishingCheck()}
                disabled={loading}
                className="px-6 py-3 bg-indigo-600 hover:bg-indigo-500 text-white rounded-xl text-xs font-semibold transition-all flex items-center gap-2 shadow-lg shadow-indigo-600/20 disabled:opacity-50 cursor-pointer whitespace-nowrap"
              >
                {loading ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Search className="w-4 h-4" />}
                فحص الانتحال
              </button>
            </div>

            {phishResult && (
              <div className="bg-gray-950 border border-gray-800 rounded-2xl p-6 space-y-6 text-xs">
                <div className="flex items-center justify-between pb-3 border-b border-gray-800">
                  <span className="text-gray-300 font-bold">نتيجة التحليل السيبراني:</span>
                  <span className={`px-3 py-1 rounded-full font-bold font-mono ${
                    phishResult.riskLevel === 'حرج'
                      ? 'bg-red-500/20 text-red-400 border border-red-500/30'
                      : phishResult.riskLevel === 'آمن'
                      ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30'
                      : 'bg-amber-500/20 text-amber-400 border border-amber-500/30'
                  }`}>
                    {phishResult.riskVerdict}
                  </span>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-4 font-mono">
                  <div className="p-4 bg-gray-900 border border-gray-800 rounded-xl">
                    <span className="text-gray-400 block mb-1">النطاق المفحوص:</span>
                    <span className="text-white font-bold" dir="ltr">{phishResult.domain}</span>
                  </div>
                  <div className="p-4 bg-gray-900 border border-gray-800 rounded-xl">
                    <span className="text-gray-400 block mb-1">حالة Punycode / Homograph:</span>
                    <span className={phishResult.isPunycode ? 'text-red-400 font-bold' : 'text-emerald-400 font-bold'}>
                      {phishResult.isPunycode ? 'مكتشف (يستخدم ترميز خبيث)' : 'سليم'}
                    </span>
                  </div>
                  <div className="p-4 bg-gray-900 border border-gray-800 rounded-xl">
                    <span className="text-gray-400 block mb-1">أقرب جهة رسمية مقارنةً:</span>
                    <span className="text-indigo-400 font-bold">{phishResult.closestMatch?.name} ({phishResult.closestMatch?.domain})</span>
                  </div>
                </div>

                <div className="p-4 bg-gray-900 border border-gray-800 rounded-xl space-y-2">
                  <span className="text-gray-300 font-bold">سجلات DNS الفعلية (DoH):</span>
                  {phishResult.dohRecord?.Answer && phishResult.dohRecord.Answer.length > 0 ? (
                    <div className="font-mono text-[11px] text-gray-400 space-y-1" dir="ltr">
                      {phishResult.dohRecord.Answer.map((a: any, idx: number) => (
                        <div key={idx}>IP Address: {a.data} (TTL: {a.TTL})</div>
                      ))}
                    </div>
                  ) : (
                    <div className="font-mono text-[11px] text-amber-400">
                      لم يتم العثور على سجل A مباشر (أو تعذّر الاستجابة من مزود DNS)
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* --- TAB 2: IQ ISP & ASN Lookup --- */}
      {activeTab === 'asn' && (
        <div className="bg-gray-900 border border-gray-800 rounded-2xl p-6 shadow-xl space-y-6">
          <div className="flex items-center gap-3">
            <div className="p-3 bg-indigo-500/10 border border-indigo-500/20 rounded-xl text-indigo-400">
              <Server className="w-6 h-6" />
            </div>
            <div>
              <h3 className="text-lg font-bold text-white">فاحص مزودي الخدمة والـ ASN العراقي (IQ ISP & ASN Lookup)</h3>
              <p className="text-gray-400 text-xs">الاستعلام الحي عن النطاقات وعناوين IP لمعرفة مسار شبكات الاتصالات العراقية والدولية وسجلات الـ DNS</p>
            </div>
          </div>

          <div className="space-y-4">
            <div className="flex gap-2">
              <input
                type="text"
                value={asnInput}
                onChange={(e) => setAsnInput(e.target.value)}
                placeholder="أدخل IP (مثال: 37.236.x.x) أو نطاق (مثال: earthlink.iq)..."
                className="flex-1 bg-gray-950 border border-gray-700 rounded-xl px-4 py-3 text-sm text-white placeholder-gray-500 focus:outline-none focus:border-indigo-500 font-mono"
                dir="ltr"
              />
              <button
                onClick={() => void handleRunAsnLookup()}
                disabled={loading}
                className="px-6 py-3 bg-indigo-600 hover:bg-indigo-500 text-white rounded-xl text-xs font-semibold transition-all flex items-center gap-2 shadow-lg shadow-indigo-600/20 disabled:opacity-50 cursor-pointer whitespace-nowrap"
              >
                {loading ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Search className="w-4 h-4" />}
                استعلام ASN
              </button>
            </div>

            {asnResult && (
              <div className="bg-gray-950 border border-gray-800 rounded-2xl p-6 space-y-6 text-xs">
                <div className="flex items-center justify-between pb-3 border-b border-gray-800">
                  <span className="text-gray-300 font-bold">معلومات الشبكة والمزود:</span>
                  <span className={`px-3 py-1 rounded-full font-bold font-mono ${asnResult.isIraqiNetwork ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30' : 'bg-blue-500/20 text-blue-400 border border-blue-500/30'}`}>
                    {asnResult.isIraqiNetwork ? 'شبكة عراقية محلية (IQ Telecom)' : 'شبكة دولية'}
                  </span>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-4 gap-4 font-mono">
                  <div className="p-4 bg-gray-900 border border-gray-800 rounded-xl">
                    <span className="text-gray-400 block mb-1">رقم ASN:</span>
                    <span className="text-white font-bold">{asnResult.asnNum}</span>
                  </div>
                  <div className="p-4 bg-gray-900 border border-gray-800 rounded-xl">
                    <span className="text-gray-400 block mb-1">اسم المزود (ISP):</span>
                    <span className="text-indigo-400 font-bold truncate block">{asnResult.ispName}</span>
                  </div>
                  <div className="p-4 bg-gray-900 border border-gray-800 rounded-xl">
                    <span className="text-gray-400 block mb-1">الدولة:</span>
                    <span className="text-emerald-400 font-bold">{asnResult.geo?.country || asnResult.countryCode}</span>
                  </div>
                  <div className="p-4 bg-gray-900 border border-gray-800 rounded-xl">
                    <span className="text-gray-400 block mb-1">المدينة:</span>
                    <span className="text-amber-400 font-bold">{asnResult.geo?.city || '—'}</span>
                  </div>
                </div>

                {/* DNS Records */}
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 font-mono">
                  <div className="p-4 bg-gray-900 border border-gray-800 rounded-xl space-y-2">
                    <span className="text-gray-300 font-bold block">سجلات A & MX:</span>
                    <div className="text-[11px] text-gray-400 space-y-1 max-h-36 overflow-y-auto" dir="ltr">
                      {asnResult.dnsRecords.a?.map((r: any, i: number) => (
                        <div key={i}>A: {r.data}</div>
                      ))}
                      {asnResult.dnsRecords.mx?.map((r: any, i: number) => (
                        <div key={i}>MX: {r.data}</div>
                      ))}
                    </div>
                  </div>
                  <div className="p-4 bg-gray-900 border border-gray-800 rounded-xl space-y-2">
                    <span className="text-gray-300 font-bold block">سجلات NS & TXT:</span>
                    <div className="text-[11px] text-gray-400 space-y-1 max-h-36 overflow-y-auto" dir="ltr">
                      {asnResult.dnsRecords.ns?.map((r: any, i: number) => (
                        <div key={i}>NS: {r.data}</div>
                      ))}
                      {asnResult.dnsRecords.txt?.map((r: any, i: number) => (
                        <div key={i} className="truncate">TXT: {r.data}</div>
                      ))}
                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* --- TAB 3: IQ Domain Security Auditor --- */}
      {activeTab === 'auditor' && (
        <div className="bg-gray-900 border border-gray-800 rounded-2xl p-6 shadow-xl space-y-6">
          <div className="flex items-center gap-3">
            <div className="p-3 bg-amber-500/10 border border-amber-500/20 rounded-xl text-amber-400">
              <Lock className="w-6 h-6" />
            </div>
            <div>
              <h3 className="text-lg font-bold text-white">مدقق أمان النطاقات العراقية (IQ Domain Security Auditor)</h3>
              <p className="text-gray-400 text-xs">فحص آليات حماية البريد والنطاق (SPF, DMARC, NS, SOA) عبر استعلامات DoH المباشرة</p>
            </div>
          </div>

          <div className="space-y-4">
            <div className="flex gap-2">
              <input
                type="text"
                value={auditDomainInput}
                onChange={(e) => setAuditDomainInput(e.target.value)}
                placeholder="أدخل النطاق (مثال: cbi.iq أو pmo.gov.iq)..."
                className="flex-1 bg-gray-950 border border-gray-700 rounded-xl px-4 py-3 text-sm text-white placeholder-gray-500 focus:outline-none focus:border-indigo-500 font-mono"
                dir="ltr"
              />
              <button
                onClick={() => void handleRunDomainAuditor()}
                disabled={loading}
                className="px-6 py-3 bg-indigo-600 hover:bg-indigo-500 text-white rounded-xl text-xs font-semibold transition-all flex items-center gap-2 shadow-lg shadow-indigo-600/20 disabled:opacity-50 cursor-pointer whitespace-nowrap"
              >
                {loading ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Search className="w-4 h-4" />}
                تدقيق أمان النطاق
              </button>
            </div>

            {auditResult && (
              <div className="bg-gray-950 border border-gray-800 rounded-2xl p-6 space-y-6 text-xs">
                <div className="flex items-center justify-between pb-3 border-b border-gray-800">
                  <span className="text-gray-300 font-bold">تقرير التدقيق الأمني للنطاق:</span>
                  <span className="px-3 py-1 rounded-full font-bold font-mono bg-indigo-500/20 text-indigo-300 border border-indigo-500/30">
                    تقييم الأمان: {auditResult.score}%
                  </span>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 font-mono">
                  <div className="p-4 bg-gray-900 border border-gray-800 rounded-xl space-y-1">
                    <span className="text-gray-400 block">سجل SPF (حماية البريد):</span>
                    <span className={auditResult.spfRecord ? 'text-emerald-400 font-bold block truncate' : 'text-red-400 font-bold block'}>
                      {auditResult.spfRecord || 'غير مفعل (مفقود)'}
                    </span>
                  </div>
                  <div className="p-4 bg-gray-900 border border-gray-800 rounded-xl space-y-1">
                    <span className="text-gray-400 block">سجل DMARC (سياسة المصادقة):</span>
                    <span className={auditResult.dmarcRecord ? 'text-emerald-400 font-bold block truncate' : 'text-red-400 font-bold block'}>
                      {auditResult.dmarcRecord || 'غير مفعل (مفقود _dmarc)'}
                    </span>
                  </div>
                </div>

                <div className="p-4 bg-gray-900 border border-gray-800 rounded-xl space-y-2">
                  <span className="text-gray-300 font-bold block">النتائج والتوصيات الأمنية:</span>
                  <ul className="list-disc list-inside space-y-1 text-gray-300">
                    {auditResult.findings.map((f: string, idx: number) => (
                      <li key={idx} className={f.includes('تحذير') ? 'text-amber-400' : 'text-emerald-300'}>{f}</li>
                    ))}
                  </ul>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* --- TAB 4: IQ Extortion Evidence Kit --- */}
      {activeTab === 'extortion' && (
        <div className="bg-gray-900 border border-gray-800 rounded-2xl p-6 shadow-xl space-y-6">
          <div className="flex items-center gap-3">
            <div className="p-3 bg-emerald-500/10 border border-emerald-500/20 rounded-xl text-emerald-400">
              <FileText className="w-6 h-6" />
            </div>
            <div>
              <h3 className="text-lg font-bold text-white">توثيق بلاغات الابتزاز الرقمي والأدلة الجنائية (IQ Extortion Evidence Kit)</h3>
              <p className="text-gray-400 text-xs">نموذج بلاغ رسمي متكامل، حساب بصمات SHA-256، وحفظ آمن في Firestore مع ربط بملفات التحقيق</p>
            </div>
          </div>

          <form onSubmit={handleSaveExtortionReport} className="space-y-4 bg-gray-950 p-6 rounded-2xl border border-gray-800">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-semibold text-gray-300 mb-1">عنوان البلاغ / اسم الضحية أو القضية:</label>
                <input
                  type="text"
                  value={extortTitle}
                  onChange={(e) => setExtortTitle(e.target.value)}
                  placeholder="بلاغ ابتزاز رقمي - بغداد"
                  className="w-full bg-gray-900 border border-gray-700 rounded-xl px-4 py-2.5 text-sm text-white placeholder-gray-500 focus:outline-none focus:border-indigo-500"
                  required
                />
              </div>
              <div>
                <label className="block text-xs font-semibold text-gray-300 mb-1">معرّف جهة الابتزاز (رقم هاتف، حساب تليجرام، أو رابط):</label>
                <input
                  type="text"
                  value={extortTarget}
                  onChange={(e) => setExtortTarget(e.target.value)}
                  placeholder="@extortioner_handle أو 07xxxxxxxxx"
                  className="w-full bg-gray-900 border border-gray-700 rounded-xl px-4 py-2.5 text-sm text-white placeholder-gray-500 font-mono focus:outline-none focus:border-indigo-500"
                  dir="ltr"
                  required
                />
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-semibold text-gray-300 mb-1">مستوى الخطورة الأمني:</label>
                <select
                  value={extortSeverity}
                  onChange={(e) => setExtortSeverity(e.target.value as any)}
                  className="w-full bg-gray-900 border border-gray-700 rounded-xl px-4 py-2.5 text-sm text-white focus:outline-none focus:border-indigo-500"
                >
                  <option value="حرج">حرج (Critical)</option>
                  <option value="مرتفع">مرتفع (High)</option>
                  <option value="متوسط">متوسط (Medium)</option>
                </select>
              </div>
              <div>
                <label className="block text-xs font-semibold text-gray-300 mb-1">إرفاق لقطات شاشة أو أدلة (مجلد/ملفات):</label>
                <input
                  type="file"
                  multiple
                  onChange={(e) => setExtortFiles(Array.from(e.target.files || []))}
                  className="w-full text-xs text-gray-400 file:mr-4 file:py-2 file:px-4 file:rounded-xl file:border-0 file:text-xs file:font-semibold file:bg-gray-800 file:text-indigo-300 hover:file:bg-gray-700 bg-gray-900 p-2 rounded-xl border border-gray-700 font-mono"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-semibold text-gray-300 mb-1">ملاحظات التحقيق وتفاصيل الوقائع:</label>
              <textarea
                value={extortNotes}
                onChange={(e) => setExtortNotes(e.target.value)}
                rows={3}
                placeholder="اكتب تفاصيل البلاغ والتهديدات المرصودة..."
                className="w-full bg-gray-900 border border-gray-700 rounded-xl px-4 py-2.5 text-sm text-white placeholder-gray-500 focus:outline-none focus:border-indigo-500"
              />
            </div>

            <div className="flex justify-end pt-2">
              <button
                type="submit"
                disabled={saving}
                className="px-6 py-3 bg-emerald-600 hover:bg-emerald-500 text-white rounded-xl text-xs font-bold shadow-lg shadow-emerald-600/20 transition-all flex items-center gap-2 cursor-pointer disabled:opacity-50"
              >
                {saving ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Database className="w-4 h-4" />}
                توثيق البلاغ وحفظ الأدلة في Firestore
              </button>
            </div>
          </form>

          {submittedExtortions.length > 0 && (
            <div className="space-y-3 pt-4">
              <h4 className="text-sm font-bold text-white">البلاغات الموثقة في الجلسة الحالية:</h4>
              {submittedExtortions.map((item) => (
                <div key={item.id} className="p-4 bg-gray-950 border border-gray-800 rounded-xl flex items-center justify-between text-xs">
                  <div className="space-y-1">
                    <div className="font-bold text-white text-sm">{item.title}</div>
                    <div className="text-gray-400 font-mono" dir="ltr">Target: {item.targetIdentifier} · Severity: {item.severity}</div>
                    <div className="text-emerald-400 font-mono text-[10px]">الملفات المرفقة: {item.attachments.length} ملف (بصمة SHA-256 موثقة)</div>
                  </div>
                  <button
                    onClick={() => exportExtortionJson(item)}
                    className="px-3 py-1.5 bg-indigo-600/20 hover:bg-indigo-600/30 text-indigo-300 border border-indigo-500/30 rounded-lg font-bold flex items-center gap-1.5 cursor-pointer"
                  >
                    <span>تصدير JSON</span>
                    <ExternalLink className="w-3 h-3" />
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* --- TAB 5: WhatsApp & Phone Incident Analyzer --- */}
      {activeTab === 'whatsapp' && (
        <div className="bg-gray-900 border border-gray-800 rounded-2xl p-6 shadow-xl space-y-6">
          <div className="flex items-center gap-3">
            <div className="p-3 bg-emerald-500/10 border border-emerald-500/20 rounded-xl text-emerald-400">
              <Smartphone className="w-6 h-6" />
            </div>
            <div>
              <h3 className="text-lg font-bold text-white">محلل أرقام وبلاغات واتساب الاحتيالية (WhatsApp & Phone Incident Analyzer)</h3>
              <p className="text-gray-400 text-xs">تحليل هيكل رقم الهاتف (مفاتيح العراق والدول)، فحص مؤشرات الهندسة الاجتماعية في رسائل الواتساب، وبصمة SHA-256 للحفظ في Firestore</p>
            </div>
          </div>

          <div className="space-y-4 bg-gray-950 p-6 rounded-2xl border border-gray-800">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-semibold text-gray-300 mb-1">رقم الهاتف المشبوه (مع مفتاح الدولة):</label>
                <input
                  type="text"
                  value={waPhoneInput}
                  onChange={(e) => setWaPhoneInput(e.target.value)}
                  placeholder="+9647801234567"
                  className="w-full bg-gray-900 border border-gray-700 rounded-xl px-4 py-2.5 text-sm text-white placeholder-gray-500 font-mono focus:outline-none focus:border-indigo-500"
                  dir="ltr"
                />
              </div>
              <div>
                <label className="block text-xs font-semibold text-gray-300 mb-1">رابط مرفق في الرسالة (اختياري):</label>
                <input
                  type="text"
                  value={waLinkInput}
                  onChange={(e) => setWaLinkInput(e.target.value)}
                  placeholder="https://example.com/claim-prize"
                  className="w-full bg-gray-900 border border-gray-700 rounded-xl px-4 py-2.5 text-sm text-white placeholder-gray-500 font-mono focus:outline-none focus:border-indigo-500"
                  dir="ltr"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-semibold text-gray-300 mb-1">نص رسالة الواتساب الواردة:</label>
              <textarea
                value={waMessageInput}
                onChange={(e) => setWaMessageInput(e.target.value)}
                rows={4}
                placeholder="الصق نص الرسالة هنا (مثال: مبروك لقد ربحت جائزة مالية من زين العراق، يرجى إرسال رمز الـ OTP أو الضغط على الرابط)..."
                className="w-full bg-gray-900 border border-gray-700 rounded-xl px-4 py-2.5 text-sm text-white placeholder-gray-500 focus:outline-none focus:border-indigo-500"
              />
            </div>

            <div className="flex flex-col sm:flex-row sm:justify-between sm:items-center gap-3 pt-2">
              <div className="text-[11px] text-amber-300/90 bg-amber-500/10 border border-amber-500/20 rounded-xl px-3 py-2">
                تنبيه مهم: تحليل رقم الهاتف يعتمد حصراً على البنية الدولية ومفتاح الدولة ونمط المشغّل، ولا يقدّم أي تتبع سري أو اختراق للأجهزة.
              </div>
              <button
                onClick={handleRunWaAnalysis}
                disabled={loading}
                className="px-6 py-3 bg-indigo-600 hover:bg-indigo-500 text-white rounded-xl text-xs font-bold shadow-lg shadow-indigo-600/20 transition-all flex items-center justify-center gap-2 cursor-pointer disabled:opacity-50 shrink-0"
              >
                {loading ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Search className="w-4 h-4" />}
                تحليل البلاغ والرسالة
              </button>
            </div>

            {waAnalysisResult && (
              <div className="bg-gray-900 border border-gray-800 rounded-2xl p-6 space-y-6 text-xs mt-4">
                <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-gray-800">
                  <span className="text-gray-300 font-bold">تقرير تحليل حادثة واتساب:</span>
                  <span className={`px-3 py-1 rounded-full font-bold font-mono ${
                    waAnalysisResult.riskLevel === 'حرج'
                      ? 'bg-red-500/20 text-red-400 border border-red-500/30'
                      : waAnalysisResult.riskLevel === 'مرتفع'
                      ? 'bg-amber-500/20 text-amber-400 border border-amber-500/30'
                      : 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30'
                  }`}>
                    {waAnalysisResult.verdict}
                  </span>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-4 font-mono">
                  <div className="p-4 bg-gray-950 border border-gray-800 rounded-xl space-y-1">
                    <span className="text-gray-400 block">بنية الرقم ومفتاح الدولة:</span>
                    <span className="text-white font-bold block" dir="ltr">{waAnalysisResult.phoneInfo.formatted}</span>
                    <span className="text-indigo-400 text-[11px] block">
                      {waAnalysisResult.phoneInfo.country} ({waAnalysisResult.phoneInfo.countryCode})
                    </span>
                    <span className="text-gray-300 text-[10px] block">
                      {waAnalysisResult.phoneInfo.lineType} · {waAnalysisResult.phoneInfo.carrierHint}
                    </span>
                  </div>
                  <div className="p-4 bg-gray-950 border border-gray-800 rounded-xl space-y-1">
                    <span className="text-gray-400 block">مؤشرات الاحتيال المرصودة:</span>
                    <span className={`font-bold text-sm block ${waAnalysisResult.socialEngineeringFlags.length > 0 ? 'text-red-400' : 'text-emerald-400'}`}>
                      {waAnalysisResult.socialEngineeringFlags.length} مؤشر مكتشف
                    </span>
                    <span className="text-gray-400 text-[10px] block">
                      وقت الفحص: {new Date(waAnalysisResult.checkedAt).toLocaleString('en-GB')}
                    </span>
                  </div>
                  <div className="p-4 bg-gray-950 border border-gray-800 rounded-xl space-y-1">
                    <span className="text-gray-400 block">بصمة SHA-256 التوثيقية (Web Crypto):</span>
                    <span className="text-emerald-400 font-mono text-[10px] break-all block" dir="ltr">{waAnalysisResult.sha256Seal}</span>
                  </div>
                </div>

                {waAnalysisResult.socialEngineeringFlags.length > 0 && (
                  <div className="p-4 bg-red-950/20 border border-red-900/40 rounded-xl space-y-1">
                    <span className="text-red-400 font-bold block">مؤشرات الاحتيال والضغط وانتحال الصفة:</span>
                    <ul className="list-disc list-inside text-red-300 space-y-1">
                      {waAnalysisResult.socialEngineeringFlags.map((flag: string, idx: number) => (
                        <li key={idx}>{flag}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {waAnalysisResult.linkInspection && (
                  <div className="p-4 bg-gray-950 border border-gray-800 rounded-xl space-y-3">
                    <div className="flex items-center justify-between flex-wrap gap-2">
                      <span className="text-indigo-300 font-bold">فحص بنية الرابط المرفق وسجلات DoH DNS:</span>
                      <span className="font-mono text-[11px] text-gray-300" dir="ltr">
                        {waAnalysisResult.linkInspection.hostname} ({waAnalysisResult.linkInspection.protocol})
                      </span>
                    </div>
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-2 font-mono text-[11px]">
                      <div className="p-2.5 rounded-lg bg-gray-900 border border-gray-800">
                        <span className="text-gray-400 block">تشفير HTTPS:</span>
                        <span className={waAnalysisResult.linkInspection.isHttps ? 'text-emerald-400 font-bold' : 'text-red-400 font-bold'}>
                          {waAnalysisResult.linkInspection.isHttps ? 'نعم (HTTPS)' : 'غير مشفر'}
                        </span>
                      </div>
                      <div className="p-2.5 rounded-lg bg-gray-900 border border-gray-800">
                        <span className="text-gray-400 block">اختصار/تمويه:</span>
                        <span className={waAnalysisResult.linkInspection.isShortener || waAnalysisResult.linkInspection.isPunycode ? 'text-red-400 font-bold' : 'text-emerald-400 font-bold'}>
                          {waAnalysisResult.linkInspection.isShortener ? 'رابط مختصر' : waAnalysisResult.linkInspection.isPunycode ? 'Punycode' : 'سليم'}
                        </span>
                      </div>
                      <div className="p-2.5 rounded-lg bg-gray-900 border border-gray-800">
                        <span className="text-gray-400 block">المعاملات (Params):</span>
                        <span className="text-white font-bold">{waAnalysisResult.linkInspection.paramsCount}</span>
                      </div>
                      <div className="p-2.5 rounded-lg bg-gray-900 border border-gray-800">
                        <span className="text-gray-400 block">مزود DoH:</span>
                        <span className="text-indigo-300 font-bold" dir="ltr">{waAnalysisResult.linkInspection.dohProvider}</span>
                      </div>
                    </div>
                    <div className="font-mono text-[11px] bg-gray-900 p-3 rounded-lg border border-gray-800" dir="ltr">
                      {waAnalysisResult.linkInspection.dnsAnswers?.length > 0 ? (
                        waAnalysisResult.linkInspection.dnsAnswers.map((a: any, i: number) => (
                          <div key={i} className="text-emerald-300">A Record: {a.data} (TTL: {a.TTL}s)</div>
                        ))
                      ) : (
                        <div className="text-amber-400" dir="rtl">لم يتم العثور على سجل A مباشر (أو تعذّر الاستجابة من مزود DNS)</div>
                      )}
                    </div>
                  </div>
                )}

                <div className="flex justify-end pt-2">
                  <button
                    onClick={() => void handleSaveWaIncident(waAnalysisResult)}
                    disabled={savingWa}
                    className="px-5 py-2.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded-xl text-xs font-semibold flex items-center gap-2 shadow-lg shadow-emerald-600/20 transition-all cursor-pointer disabled:opacity-50"
                  >
                    <Database className="w-4 h-4" />
                    حفظ الحادثة والبصمة كدليل موثق في Firestore
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* --- TAB 6: Real Phone Info (Focused & Instant) --- */}
      {activeTab === 'phone_info' && (
        <div className="bg-gray-900 border border-gray-800 rounded-2xl p-6 shadow-xl space-y-6">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="p-3 bg-sky-500/10 border border-sky-500/20 rounded-xl text-sky-400">
                <Phone className="w-6 h-6" />
              </div>
              <div>
                <h3 className="text-lg font-bold text-white">معلومات رقم الهاتف الحقيقية (Real Phone Info)</h3>
                <p className="text-gray-400 text-xs">
                  تحليل فوري ودقيق لبنية الرقم الدولية والمحلية، المنطقة الزمنية، تفصيل البادئة والمشترك، المشغّل، الارتباطات في Firestore، وبصمة SHA-256
                </p>
              </div>
            </div>
            {userUid && (
              <button
                type="button"
                onClick={() => void loadUserFirestorePhoneIndex()}
                disabled={loadingPhoneRecords}
                className="px-3.5 py-2 rounded-xl bg-gray-950 hover:bg-gray-800 border border-gray-700 text-xs font-semibold text-gray-200 flex items-center gap-2 cursor-pointer shrink-0"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${loadingPhoneRecords ? 'animate-spin' : ''}`} />
                <span>تحديث فهرس سجلاتك ({firestorePhoneIndex.length})</span>
              </button>
            )}
          </div>

          <div className="space-y-2">
            <label className="block text-xs font-semibold text-gray-300">أدخل رقم الهاتف للفحص الفوري:</label>
            <input
              type="text"
              value={realPhoneInput}
              onChange={(e) => setRealPhoneInput(e.target.value)}
              placeholder="مثال: +9647801234567 أو 07701234567 أو +966501234567..."
              className="w-full bg-gray-950 border border-gray-700 rounded-xl px-4 py-3 text-base text-white placeholder-gray-500 font-mono focus:outline-none focus:border-sky-500"
              dir="ltr"
            />
          </div>

          {realPhoneInfo && (
            <div className="space-y-5 animate-fadeIn">
              {/* Section 1: Detailed Structure & Numbering */}
              <div className="bg-gray-950 border border-gray-800 rounded-2xl p-5 space-y-4">
                <div className="flex items-center justify-between flex-wrap gap-2 pb-2 border-b border-gray-800">
                  <span className="text-sm font-bold text-white flex items-center gap-2">
                    <Hash className="w-4 h-4 text-sky-400" />
                    1. البنية والترقيم التفصيلي
                  </span>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs text-gray-300">
                      {realPhoneInfo.totalDigits} خانة دولية · {realPhoneInfo.nationalDigitsCount} وطنية
                    </span>
                    <span
                      className={`px-2.5 py-0.5 rounded-full font-bold text-[11px] ${
                        realPhoneInfo.validityStatus === 'سليمة'
                          ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30'
                          : realPhoneInfo.validityStatus === 'ناقصة' || realPhoneInfo.validityStatus === 'زائدة'
                          ? 'bg-amber-500/20 text-amber-400 border border-amber-500/30'
                          : 'bg-red-500/20 text-red-400 border border-red-500/30'
                      }`}
                    >
                      {realPhoneInfo.validityStatus}
                    </span>
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
                  <div className="p-3.5 bg-gray-900 border border-gray-800 rounded-xl space-y-1">
                    <span className="text-gray-400 block">الصيغة الدولية (E.164):</span>
                    <span className="text-white font-mono font-bold text-sm block" dir="ltr">
                      {realPhoneInfo.e164}
                    </span>
                  </div>

                  <div className="p-3.5 bg-gray-900 border border-gray-800 rounded-xl space-y-1">
                    <span className="text-gray-400 block">الصيغة المحلية:</span>
                    <span className="text-sky-400 font-mono font-bold text-sm block" dir="ltr">
                      {realPhoneInfo.localFormat}
                    </span>
                  </div>

                  <div className="p-3.5 bg-gray-900 border border-gray-800 rounded-xl space-y-1">
                    <span className="text-gray-400 block">صيغة الاتصال الدولي (00...):</span>
                    <span className="text-indigo-300 font-mono font-bold text-sm block" dir="ltr">
                      {realPhoneInfo.internationalDialFormat}
                    </span>
                  </div>

                  <div className="p-3.5 bg-gray-900 border border-gray-800 rounded-xl space-y-1">
                    <span className="text-gray-400 block">مفتاح الدولة واسم البلد:</span>
                    <span className="text-white font-bold block">
                      <span className="font-mono text-indigo-400" dir="ltr">{realPhoneInfo.countryCode}</span> · {realPhoneInfo.countryName}
                    </span>
                  </div>

                  <div className="p-3.5 bg-gray-900 border border-gray-800 rounded-xl space-y-1">
                    <span className="text-gray-400 block">المنطقة الزمنية المعتمدة للبلد:</span>
                    <span className="text-emerald-300 font-mono font-bold block" dir="ltr">
                      {realPhoneInfo.countryTimezone}
                    </span>
                  </div>

                  <div className="p-3.5 bg-gray-900 border border-gray-800 rounded-xl space-y-1">
                    <span className="text-gray-400 block">تفصيل البادئة / الرمز مقابل المشترك:</span>
                    <div className="flex items-center gap-2 font-mono font-bold text-xs flex-wrap" dir="ltr">
                      <span className="px-2 py-0.5 rounded bg-indigo-500/15 text-indigo-300 border border-indigo-500/30">
                        CC: {realPhoneInfo.rawCountryDigits || '—'}
                      </span>
                      <span className="px-2 py-0.5 rounded bg-sky-500/15 text-sky-300 border border-sky-500/30">
                        Prefix: {realPhoneInfo.prefixSegment}
                      </span>
                      <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                        Subscriber: {realPhoneInfo.subscriberSegment}
                      </span>
                    </div>
                  </div>
                </div>

                <div className="text-[11px] text-gray-400">
                  تفصيل الصياغة: <span className="text-gray-200">{realPhoneInfo.validityDetail}</span>
                </div>
              </div>

              {/* Section 2: Network & Carrier */}
              <div className="bg-gray-950 border border-gray-800 rounded-2xl p-5 space-y-3 text-xs">
                <span className="text-sm font-bold text-white flex items-center gap-2 pb-2 border-b border-gray-800">
                  <Activity className="w-4 h-4 text-emerald-400" />
                  2. الشبكة والمشغّل
                </span>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="p-3.5 bg-gray-900 border border-gray-800 rounded-xl space-y-1">
                    <span className="text-gray-400 block">تصنيف نوع الخط:</span>
                    <span className="text-emerald-400 font-bold text-sm block">{realPhoneInfo.lineType}</span>
                  </div>
                  <div className="p-3.5 bg-gray-900 border border-gray-800 rounded-xl space-y-1">
                    <span className="text-gray-400 block">المشغّل / الفئة العامة للبادئة المعروفة:</span>
                    <span className="text-indigo-300 font-bold text-sm block">{realPhoneInfo.carrierOrRange}</span>
                  </div>
                </div>
              </div>

              {/* Section 3: Records & Correlations */}
              <div className="bg-gray-950 border border-gray-800 rounded-2xl p-5 space-y-4 text-xs">
                <div className="flex items-center justify-between flex-wrap gap-2 pb-2 border-b border-gray-800">
                  <span className="text-sm font-bold text-white flex items-center gap-2">
                    <Database className="w-4 h-4 text-indigo-400" />
                    3. السجلات والارتباطات في Firestore
                  </span>
                  {!userUid ? (
                    <span className="text-gray-400">سجّل الدخول لتفعيل البحث في سجلاتك</span>
                  ) : realPhoneInfo.occurrencesCount > 0 ? (
                    <span className="px-2.5 py-0.5 rounded-full bg-red-500/20 text-red-400 border border-red-500/30 font-bold">
                      عدد مرات الظهور: {realPhoneInfo.occurrencesCount}
                    </span>
                  ) : (
                    <span className="px-2.5 py-0.5 rounded-full bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 font-bold">
                      غير مسجل مسبقاً في سجلاتك (0)
                    </span>
                  )}
                </div>

                {userUid && realPhoneInfo.occurrencesCount > 0 && (
                  <>
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 font-mono">
                      <div className="p-3 bg-gray-900 border border-gray-800 rounded-xl space-y-1">
                        <span className="text-gray-400 block font-sans">عدد مرات الظهور:</span>
                        <span className="text-white font-bold text-sm block">{realPhoneInfo.occurrencesCount} سجل</span>
                      </div>
                      <div className="p-3 bg-gray-900 border border-gray-800 rounded-xl space-y-1">
                        <span className="text-gray-400 block font-sans">أول تسجيل:</span>
                        <span className="text-sky-300 font-bold block" dir="ltr">
                          {realPhoneInfo.firstSeen ? new Date(realPhoneInfo.firstSeen).toLocaleString('en-GB') : 'غير متوفر'}
                        </span>
                      </div>
                      <div className="p-3 bg-gray-900 border border-gray-800 rounded-xl space-y-1">
                        <span className="text-gray-400 block font-sans">آخر تسجيل:</span>
                        <span className="text-amber-300 font-bold block" dir="ltr">
                          {realPhoneInfo.lastSeen ? new Date(realPhoneInfo.lastSeen).toLocaleString('en-GB') : 'غير متوفر'}
                        </span>
                      </div>
                    </div>

                    <div className="space-y-1.5">
                      <span className="text-gray-400 block font-semibold">السجلات المطابقة وأنواعها:</span>
                      {realPhoneInfo.firestoreMatches.map((m) => (
                        <div key={`${m.source}-${m.id}`} className="p-3 bg-gray-900 border border-gray-800 rounded-xl flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                          <div className="min-w-0">
                            <div className="text-white font-semibold truncate">{m.title}</div>
                            {m.createdAt && (
                              <div className="text-[10px] font-mono text-gray-400" dir="ltr">
                                {new Date(m.createdAt).toLocaleString('en-GB')}
                              </div>
                            )}
                          </div>
                          <span className="px-2.5 py-1 rounded-lg bg-indigo-500/15 border border-indigo-500/30 text-[10px] font-mono text-indigo-300 shrink-0">
                            {m.recordType}
                          </span>
                        </div>
                      ))}
                    </div>

                    {realPhoneInfo.linkedTargets.length > 0 && (
                      <div className="p-3.5 bg-gray-900 border border-gray-800 rounded-xl space-y-2.5">
                        <span className="text-indigo-300 font-bold block">النطاقات والروابط المرتبطة بالرقم في السجلات (فحص مباشر في المنصة):</span>
                        <div className="space-y-2">
                          {realPhoneInfo.linkedTargets.map((target) => {
                            let cleanHost = target;
                            try {
                              cleanHost = new URL(target.startsWith('http') ? target : `https://${target}`).hostname;
                            } catch {
                              cleanHost = target.split('/')[0];
                            }
                            return (
                              <div key={target} className="p-2.5 bg-gray-950 border border-gray-800 rounded-lg flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                                <span className="font-mono text-white text-[11px] truncate" dir="ltr">{target}</span>
                                <div className="flex items-center gap-1.5 flex-wrap shrink-0">
                                  <button
                                    type="button"
                                    onClick={() => {
                                      setPhishInput(target);
                                      setActiveTab('phishing');
                                      void handleRunPhishingCheck(target);
                                    }}
                                    className="px-2.5 py-1 rounded-lg bg-red-500/15 hover:bg-red-500/25 text-red-300 border border-red-500/30 text-[11px] font-semibold cursor-pointer"
                                  >
                                    فحص الانتحال
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => {
                                      setAsnInput(cleanHost);
                                      setActiveTab('asn');
                                      void handleRunAsnLookup(cleanHost);
                                    }}
                                    className="px-2.5 py-1 rounded-lg bg-indigo-500/15 hover:bg-indigo-500/25 text-indigo-300 border border-indigo-500/30 text-[11px] font-semibold cursor-pointer"
                                  >
                                    استعلام ASN
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => {
                                      setAuditDomainInput(cleanHost);
                                      setActiveTab('auditor');
                                      void handleRunDomainAuditor(cleanHost);
                                    }}
                                    className="px-2.5 py-1 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 text-amber-300 border border-amber-500/30 text-[11px] font-semibold cursor-pointer"
                                  >
                                    تدقيق الأمان
                                  </button>
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    )}
                  </>
                )}
              </div>

              {/* Section 4: Instant Web Crypto SHA-256 & Save to Firestore */}
              <div className="bg-gray-950 border border-gray-800 rounded-2xl p-5 space-y-3 text-xs">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-2 border-b border-gray-800">
                  <span className="text-sm font-bold text-white flex items-center gap-2">
                    <ShieldCheck className="w-4 h-4 text-emerald-400" />
                    4. بصمة SHA-256 الفورية (Web Crypto API) والحفظ في Firestore
                  </span>
                  {realPhoneSealTime && (
                    <span className="text-[10px] font-mono text-gray-400" dir="ltr">
                      {new Date(realPhoneSealTime).toLocaleString('en-GB')}
                    </span>
                  )}
                </div>

                <div className="p-3 bg-gray-900 border border-gray-800 rounded-xl space-y-1">
                  <span className="text-gray-400 block">بصمة SHA-256 الحقيقية لبنية وتفاصيل نتيجة الفحص:</span>
                  <span className="font-mono text-[11px] text-emerald-400 break-all block" dir="ltr">
                    {realPhoneSha256 || 'جاري الحساب...'}
                  </span>
                </div>

                <div className="flex justify-end">
                  <button
                    type="button"
                    onClick={() => void handleSavePhoneInfoToFirestore()}
                    disabled={savingPhoneInfo || realPhoneInfo.e164 === '—'}
                    className="px-5 py-2.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded-xl text-xs font-semibold flex items-center gap-2 shadow-lg shadow-emerald-600/20 transition-all cursor-pointer disabled:opacity-50"
                  >
                    {savingPhoneInfo ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Database className="w-4 h-4" />}
                    <span>حفظ نتيجة الفحص وبصمة SHA-256 في Firestore</span>
                  </button>
                </div>
              </div>
            </div>
          )}

          <div className="p-3.5 rounded-xl bg-amber-500/10 border border-amber-500/25 text-xs text-amber-200 flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <span>
              تنويه قانوني وتقني: بيانات الهوية والموقع الدقيق أو النشاط الخاص لا تُستخرج عبر الفحص العام، وتُتاح حصراً عبر الجهات المختصة أو مزود الاتصالات الرسمي.
            </span>
          </div>
        </div>
      )}
    </div>
  );
};
