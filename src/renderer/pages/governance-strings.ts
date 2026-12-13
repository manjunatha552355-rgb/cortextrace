// Strings for the WS-D governance screens (items 76 to 81), externalised the same way as @cortextrace/ui strings.
// English is complete. Hindi and Kannada cover the first-run consent screen (item 76.4: they ship first); every
// translation here needs a native-speaker check before use; the deployer adapts the wording (docs/legal/).

export const G_EN = {
  'consent.title': 'Before Cortextrace starts, please read this notice',
  'consent.summary': 'In short',
  'consent.read_full': 'Read the full notice',
  'consent.hide_full': 'Hide the full notice',
  'consent.language': 'Language',
  'consent.baseline': 'I have read the notice and understand what is recorded on this device',
  'consent.work_profile': 'I agree to Cortextrace monitoring the work profile on this personal device',
  'consent.content_capture': 'Optional: also record prompt and tool-output text (redacted) so incidents can be replayed',
  'consent.agree': 'I agree',
  'consent.not_now': 'Not now',
  'consent.not_now_hint': 'If you choose Not now, nothing is collected and the device stays in restricted mode: agents can run read-only actions only.',
  'consent.pick_required': 'Tick the first box to agree. Optional boxes are never ticked for you.',
  'consent.review_legal': 'This is the standard template notice. Your organisation should adapt it to local law before use.',
  'consent.badge.template': 'template, adapt before use',
  'consent.badge.org': 'organisation text',
  'consent.banner.pending': 'Cortextrace is waiting for your answer to the privacy notice. Nothing is being collected.',
  'consent.banner.restricted': 'This device is in restricted mode because baseline monitoring consent is off.',
  'consent.banner.work_profile_off': 'The work profile is off on this device.',
  'consent.banner.review': 'Review the notice',
  'consent.banner.reenable': 'Re-enable',
  'withdraw.button': 'Withdraw',
  'withdraw.confirm': 'Withdraw consent',
  'withdraw.cancel': 'Cancel',
  'withdraw.baseline': 'Turning this off will move your laptop to restricted mode. Your manager and IT security will be told that protection was turned off, not why. You can turn it back on at any time.',
  'withdraw.work_profile': 'Turning this off turns the work profile off. Company data in it is removed after {hours} hours unless you agree again before then. Your manager and IT security will be told that protection was turned off, not why.',
  'withdraw.optional': 'This capability turns off on this device within 60 seconds. Data already collected under it is deleted or anonymised, unless a legal hold applies (you will be told).',
  'withdraw.comment': 'Optional comment',
  'withdraw.share': 'Share my comment with IT security (it is never shared unless you tick this)',
  'withdraw.rate': 'You changed a consent setting recently. You can change it again after {time}.',
  'privacy.status.granted': 'On',
  'privacy.status.off': 'Off',
  'privacy.history': 'Your consent history',
  'privacy.export': 'Download history',
  'privacy.escalations': 'Reports about your devices',
  'privacy.escalations.sub': 'When protection is turned off, your manager and IT security are told that it happened, not why.',
  'privacy.none': 'Nothing here yet.',
  'denied': 'You do not have access. This needs the admin, responder or auditor role.',
} as const;
export type GKey = keyof typeof G_EN;

const HI: Partial<Record<GKey, string>> = {
  'consent.title': 'Cortextrace शुरू होने से पहले कृपया यह सूचना पढ़ें',
  'consent.summary': 'संक्षेप में',
  'consent.read_full': 'पूरी सूचना पढ़ें',
  'consent.hide_full': 'पूरी सूचना छिपाएँ',
  'consent.language': 'भाषा',
  'consent.baseline': 'मैंने सूचना पढ़ ली है और समझता/समझती हूँ कि इस डिवाइस पर क्या दर्ज होता है',
  'consent.agree': 'मैं सहमत हूँ',
  'consent.not_now': 'अभी नहीं',
  'consent.not_now_hint': 'अभी नहीं चुनने पर कुछ भी एकत्र नहीं होता और डिवाइस प्रतिबंधित मोड में रहता है।',
  'consent.pick_required': 'सहमति देने के लिए पहला बॉक्स चुनें। वैकल्पिक बॉक्स आपके लिए कभी नहीं चुने जाते।',
};
const KN: Partial<Record<GKey, string>> = {
  'consent.title': 'Cortextrace ಆರಂಭವಾಗುವ ಮೊದಲು ದಯವಿಟ್ಟು ಈ ಸೂಚನೆಯನ್ನು ಓದಿ',
  'consent.summary': 'ಸಂಕ್ಷೇಪವಾಗಿ',
  'consent.read_full': 'ಪೂರ್ಣ ಸೂಚನೆಯನ್ನು ಓದಿ',
  'consent.hide_full': 'ಪೂರ್ಣ ಸೂಚನೆಯನ್ನು ಮರೆಮಾಡಿ',
  'consent.language': 'ಭಾಷೆ',
  'consent.baseline': 'ನಾನು ಸೂಚನೆಯನ್ನು ಓದಿದ್ದೇನೆ ಮತ್ತು ಈ ಸಾಧನದಲ್ಲಿ ಏನು ದಾಖಲಾಗುತ್ತದೆ ಎಂದು ಅರ್ಥಮಾಡಿಕೊಂಡಿದ್ದೇನೆ',
  'consent.agree': 'ನಾನು ಒಪ್ಪುತ್ತೇನೆ',
  'consent.not_now': 'ಈಗ ಬೇಡ',
  'consent.not_now_hint': 'ಈಗ ಬೇಡ ಎಂದು ಆರಿಸಿದರೆ ಏನನ್ನೂ ಸಂಗ್ರಹಿಸುವುದಿಲ್ಲ ಮತ್ತು ಸಾಧನ ನಿರ್ಬಂಧಿತ ಮೋಡ್‌ನಲ್ಲಿರುತ್ತದೆ.',
  'consent.pick_required': 'ಒಪ್ಪಲು ಮೊದಲ ಬಾಕ್ಸ್ ಆರಿಸಿ. ಐಚ್ಛಿಕ ಬಾಕ್ಸ್‌ಗಳನ್ನು ನಿಮಗಾಗಿ ಎಂದಿಗೂ ಆರಿಸುವುದಿಲ್ಲ.',
};
const CATALOGUES: Record<string, Partial<Record<GKey, string>>> = { hi: HI, kn: KN };

/** `{name}` placeholders are inserted as text (React escapes them), never as HTML. Missing translations fall back to English. */
export function tg(key: GKey, vars: Record<string, string | number> = {}, locale = 'en'): string {
  return (CATALOGUES[locale.slice(0, 2)]?.[key] ?? G_EN[key]).replace(/\{(\w+)\}/g, (m, k: string) => (k in vars ? String(vars[k]) : m));
}
