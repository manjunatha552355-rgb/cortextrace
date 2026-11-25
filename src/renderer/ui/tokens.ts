// Design tokens of @cortextrace/ui (contract 7). This typed file is the source of truth; tokens.css is generated from
// it (`npm run contracts:gen`) and imported once by every app (desktop renderer, web console).
// Pure TypeScript, no React or DOM, so tests, the console and build scripts can import it.

import type { Severity } from '../../core/schema.ts';

export const THEMES = ['light', 'dark', 'high-contrast'] as const;
export type Theme = (typeof THEMES)[number];

/** Colour roles. Every theme defines every role (checked by tests/contracts/ui-tokens.test.ts). */
export const COLOR_ROLES = [
  'bg', 'sidebar', 'surface', 'surface-2', 'surface-hover', 'border', 'border-strong',
  'text', 'text-2', 'text-3', 'grid', 'axis', 'accent', 'accent-soft', 'accent-text', 'accent-strong', 'on-accent', 'focus',
  's1', 's2', 's3', 's4', 's5', 's6', 's7', 's8',
  'sev-info', 'sev-low', 'sev-medium', 'sev-high', 'sev-critical',
  'sev-info-text', 'sev-low-text', 'sev-medium-text', 'sev-high-text', 'sev-critical-text', 'on-critical',
  'good', 'good-text', 'shadow', 'shadow-lg',
] as const;
export type ColorRole = (typeof COLOR_ROLES)[number];

/** Roles used as text; each must reach 4.5:1 on every surface of its theme (WCAG 2.2 AA). */
export const TEXT_ROLES = ['text', 'text-2', 'text-3', 'accent-text', 'good-text', 'sev-info-text', 'sev-low-text', 'sev-medium-text', 'sev-high-text', 'sev-critical-text'] as const satisfies readonly ColorRole[];
/** Text-on-fill pairs (filled buttons, critical badges, counters); also 4.5:1. */
export const ON_FILL: [ColorRole, ColorRole][] = [['on-accent', 'accent-strong'], ['on-critical', 'sev-critical']];
export const SURFACE_ROLES = ['bg', 'surface', 'surface-2', 'surface-hover'] as const satisfies readonly ColorRole[];

const SERIES_LIGHT = { s1: '#2a78d6', s2: '#eb6834', s3: '#1baf7a', s4: '#eda100', s5: '#e87ba4', s6: '#008300', s7: '#4a3aa7', s8: '#e34948' };
const SERIES_DARK = { s1: '#3987e5', s2: '#d95926', s3: '#199e70', s4: '#c98500', s5: '#d55181', s6: '#008300', s7: '#9085e9', s8: '#e66767' };

export const COLORS: Record<Theme, Record<ColorRole, string>> = {
  light: {
    bg: '#f4f4f2', sidebar: 'rgba(236, 236, 233, 0.82)', surface: '#fcfcfb', 'surface-2': '#f3f3f0', 'surface-hover': '#efefeb',
    border: 'rgba(11, 11, 11, 0.09)', 'border-strong': 'rgba(11, 11, 11, 0.16)',
    text: '#0b0b0b', 'text-2': '#52514e', 'text-3': '#6b6a65', grid: '#e7e6e0', axis: '#c3c2b7',
    accent: '#2a78d6', 'accent-soft': 'rgba(42, 120, 214, 0.1)', 'accent-text': '#1f63b8', 'accent-strong': '#2a74d0', 'on-accent': '#ffffff', focus: 'rgba(42, 120, 214, 0.45)',
    ...SERIES_LIGHT,
    'sev-info': '#898781', 'sev-low': '#2a78d6', 'sev-medium': '#fab219', 'sev-high': '#ec835a', 'sev-critical': '#d03b3b',
    'sev-info-text': '#62615c', 'sev-low-text': '#1f63b8', 'sev-medium-text': '#7a5500', 'sev-high-text': '#a8441c', 'sev-critical-text': '#b42d2d', 'on-critical': '#ffffff',
    good: '#0ca30c', 'good-text': '#006300',
    shadow: '0 1px 2px rgba(0, 0, 0, 0.04), 0 4px 16px rgba(0, 0, 0, 0.04)', 'shadow-lg': '0 12px 48px rgba(0, 0, 0, 0.16)',
  },
  dark: {
    bg: '#0d0d0d', sidebar: 'rgba(22, 22, 21, 0.86)', surface: '#1a1a19', 'surface-2': '#222220', 'surface-hover': '#262624',
    border: 'rgba(255, 255, 255, 0.08)', 'border-strong': 'rgba(255, 255, 255, 0.15)',
    text: '#f5f5f3', 'text-2': '#c3c2b7', 'text-3': '#9c9a93', grid: '#2c2c2a', axis: '#383835',
    accent: '#3987e5', 'accent-soft': 'rgba(57, 135, 229, 0.16)', 'accent-text': '#6aa6ee', 'accent-strong': '#2a74d0', 'on-accent': '#ffffff', focus: 'rgba(57, 135, 229, 0.45)',
    ...SERIES_DARK,
    'sev-info': '#898781', 'sev-low': '#3987e5', 'sev-medium': '#fab219', 'sev-high': '#ec835a', 'sev-critical': '#d03b3b',
    'sev-info-text': '#a3a19a', 'sev-low-text': '#6aa6ee', 'sev-medium-text': '#f5c04a', 'sev-high-text': '#f29a77', 'sev-critical-text': '#f07575', 'on-critical': '#ffffff',
    good: '#0ca30c', 'good-text': '#2fbf2f',
    shadow: '0 1px 2px rgba(0, 0, 0, 0.3)', 'shadow-lg': '0 16px 56px rgba(0, 0, 0, 0.55)',
  },
  'high-contrast': {
    bg: '#000000', sidebar: '#000000', surface: '#000000', 'surface-2': '#111111', 'surface-hover': '#1c1c1c',
    border: '#9a9a9a', 'border-strong': '#ffffff',
    text: '#ffffff', 'text-2': '#f0f0f0', 'text-3': '#d6d6d6', grid: '#5a5a5a', axis: '#bdbdbd',
    accent: '#5cb0ff', 'accent-soft': 'rgba(92, 176, 255, 0.22)', 'accent-text': '#8cc8ff', 'accent-strong': '#5cb0ff', 'on-accent': '#000000', focus: '#ffd400',
    s1: '#5cb0ff', s2: '#ff9a5c', s3: '#3ddc97', s4: '#ffd23f', s5: '#ff8fc0', s6: '#7be37b', s7: '#b8acff', s8: '#ff7b7b',
    'sev-info': '#d6d6d6', 'sev-low': '#5cb0ff', 'sev-medium': '#ffd23f', 'sev-high': '#ff9a5c', 'sev-critical': '#ff5c5c',
    'sev-info-text': '#e6e6e6', 'sev-low-text': '#8cc8ff', 'sev-medium-text': '#ffe066', 'sev-high-text': '#ffb27f', 'sev-critical-text': '#ff8a8a', 'on-critical': '#000000',
    good: '#7be37b', 'good-text': '#9bf09b',
    shadow: 'none', 'shadow-lg': '0 0 0 2px #ffffff',
  },
};

/** 4 px spacing scale. */
export const SPACE = { '0': '0px', '1': '4px', '2': '8px', '3': '12px', '4': '16px', '5': '20px', '6': '24px', '8': '32px', '10': '40px' } as const;
/** Type scale (13 px body). Sizes are px so text scales with the page zoom to 200 percent. */
export const TYPE = {
  font: "system-ui, -apple-system, 'Segoe UI', sans-serif", mono: "ui-monospace, 'SF Mono', 'Cascadia Code', Consolas, monospace",
  'size-xs': '11px', 'size-sm': '12px', 'size-md': '13px', 'size-lg': '15px', 'size-xl': '18px', 'size-2xl': '24px',
  'weight-regular': '400', 'weight-medium': '560', 'weight-bold': '640', leading: '1.45',
} as const;
export const RADII = { 'radius-sm': '6px', radius: '10px', 'radius-lg': '12px', 'radius-pill': '999px' } as const;
export const MOTION = {
  'duration-fast': '120ms', 'duration-base': '200ms', 'duration-slow': '320ms',
  'ease-standard': 'cubic-bezier(0.2, 0, 0, 1)', 'ease-spring': 'cubic-bezier(0.3, 1.2, 0.5, 1)',
} as const;

/** Severity: colour, text colour, icon and label always travel together (never colour alone). */
export interface SeverityMeta { label: string; color: string; text: string; icon: string; rank: number }
const icon = {
  // 16x16, stroke 1.4: octagon with !, triangle with !, diamond with !, circle with down arrow, circle with i
  CRITICAL: 'M5.2 1.8h5.6l3.4 3.4v5.6l-3.4 3.4H5.2l-3.4-3.4V5.2zM8 4.8v3.6M8 10.9v.1',
  HIGH: 'M8 2 14.5 13.5h-13zM8 6.2v3.4M8 11.6v.1',
  MEDIUM: 'M8 1.8 14.2 8 8 14.2 1.8 8zM8 5.2v3.4M8 10.6v.1',
  LOW: 'M8 1.8a6.2 6.2 0 1 0 0 12.4A6.2 6.2 0 0 0 8 1.8zM8 4.8v5M5.8 7.8 8 10l2.2-2.2',
  INFO: 'M8 1.8a6.2 6.2 0 1 0 0 12.4A6.2 6.2 0 0 0 8 1.8zM8 7.2v4M8 4.9v.1',
} satisfies Record<Severity, string>;
export const SEVERITY: Record<Severity, SeverityMeta> = {
  CRITICAL: { label: 'Critical', color: 'var(--sev-critical)', text: 'var(--sev-critical-text)', icon: icon.CRITICAL, rank: 4 },
  HIGH: { label: 'High', color: 'var(--sev-high)', text: 'var(--sev-high-text)', icon: icon.HIGH, rank: 3 },
  MEDIUM: { label: 'Medium', color: 'var(--sev-medium)', text: 'var(--sev-medium-text)', icon: icon.MEDIUM, rank: 2 },
  LOW: { label: 'Low', color: 'var(--sev-low)', text: 'var(--sev-low-text)', icon: icon.LOW, rank: 1 },
  INFO: { label: 'Info', color: 'var(--sev-info)', text: 'var(--sev-info-text)', icon: icon.INFO, rank: 0 },
};

/** Risk score (0 to 100) to severity band, shared by desktop and console. */
export function riskLevel(score: number): Severity {
  return score >= 85 ? 'CRITICAL' : score >= 65 ? 'HIGH' : score >= 40 ? 'MEDIUM' : score >= 15 ? 'LOW' : 'INFO';
}

// ---------- contrast (WCAG 2.x relative luminance) ----------
function rgba(c: string): [number, number, number, number] {
  const hex = /^#([0-9a-f]{6})$/i.exec(c);
  if (hex) { const n = parseInt(hex[1]!, 16); return [(n >> 16) & 255, (n >> 8) & 255, n & 255, 1]; }
  const m = /^rgba?\(([^)]+)\)$/.exec(c);
  if (!m) throw new Error(`not a colour: ${c}`);
  const [r, g, b, a = '1'] = m[1]!.split(',').map((x) => x.trim());
  return [Number(r), Number(g), Number(b), Number(a)];
}
const lin = (v: number) => { const s = v / 255; return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4; };
const lum = ([r, g, b]: number[]) => 0.2126 * lin(r!) + 0.7152 * lin(g!) + 0.0722 * lin(b!);
/** Contrast ratio of `fg` over `bg`; a translucent `bg` is composited over `base` first. */
export function contrast(fg: string, bg: string, base = '#ffffff'): number {
  const [br, bgc, bb, ba] = rgba(bg);
  const [r0, g0, b0] = rgba(base);
  const under = [br * ba + r0! * (1 - ba), bgc * ba + g0! * (1 - ba), bb * ba + b0! * (1 - ba)];
  const a = lum(rgba(fg)), b = lum(under);
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
}

// ---------- CSS generation ----------
const SPACE_VARS = Object.fromEntries(Object.entries(SPACE).map(([k, v]) => [`space-${k}`, v]));
const decls = (o: Record<string, string>, indent = '  ') => Object.entries(o).map(([k, v]) => `${indent}--${k}: ${v};`).join('\n');
const scheme = (t: Theme) => (t === 'light' ? 'light' : 'dark');

/** tokens.css: global tokens on :root, light by default, dark and high contrast by OS setting or data-theme. */
export function tokensCss(): string {
  const theme = (t: Theme, indent = '  ') => `${indent}color-scheme: ${scheme(t)};\n${decls(COLORS[t], indent)}`;
  return [
    '/* Generated from src/renderer/ui/tokens.ts by `npm run contracts:gen`. Do not edit by hand. */',
    `:root {\n${decls({ ...SPACE_VARS, ...TYPE, ...RADII, ...MOTION })}\n${theme('light')}\n}`,
    `@media (prefers-color-scheme: dark) {\n  :root:not([data-theme]) {\n${theme('dark', '    ')}\n  }\n}`,
    `:root[data-theme='dark'] {\n${theme('dark')}\n}`,
    `@media (prefers-contrast: more) {\n  :root:not([data-theme]) {\n${theme('high-contrast', '    ')}\n  }\n}`,
    `:root[data-theme='high-contrast'] {\n${theme('high-contrast')}\n}`,
    `@media (prefers-reduced-motion: reduce) {\n  :root {\n${decls({ 'duration-fast': '0ms', 'duration-base': '0ms', 'duration-slow': '0ms' }, '    ')}\n  }\n}`,
    '',
  ].join('\n\n');
}
