# UI improvement plan

Scope: the PurpleHat web app in `frontend/`. No backend, API or workflow changes.
`vulnshop/` is a practice target, not the product, and is left alone.

**Keep:** violet on near-black (and the light theme), Inter + JetBrains Mono, the
phase colours (blue / orange / violet), the always-dark sandbox terminal, all
routes, class hooks and behaviour.

## What is wrong today

| # | Problem | Where |
|---|---|---|
| 1 | Medium and Informational findings are unreadable: the chat dot colour (`.sev-medium`) also fills the whole finding card | Findings, Report, module tests |
| 2 | A second theme button is dropped at the bottom-left of every page | `main.jsx` |
| 3 | Highlighted words in news are printed twice ("CRITICALCRITICAL") | `News.jsx` |
| 4 | Everything is upper-case, including target URLs and suggested commands (`nmap -sV` shows as `NMAP -SV`, which is a different flag) | Global |
| 5 | Secondary text is saturated violet with a glow, so nothing stands out | Global |
| 6 | Button colours disagree: 7 separate button styles, neon fill with black text, muddy disabled state | Global |
| 7 | One violet means "brand", "confirmed vulnerability", "not vulnerable" and "low severity"; Critical and High are almost the same red | Tags, verdicts |
| 8 | The active news filter has black text on violet (undefined `--bg`); the phase colours are too pale on white | Light theme |
| 9 | The sandbox placeholder is white, so it looks like a typed command | Sandbox |
| 10 | Scope fields and the session loading screen have no styles at all | Scope, loading |
| 11 | Checklist has its own header: no logo, News link or theme button | Checklist |
| 12 | The assistant panel slides under the sticky header when scrolling | Modules |
| 13 | Emoji as icons, browser `confirm()` pop-ups, no keyboard focus style | Global |
| 14 | About a third of the stylesheet styles components that no longer exist | `index.css` |

## Steps

1. **Foundation.** Split `index.css` into `styles/` files. Keep the brand tokens; add
   neutral text, line, shadow and status tokens for both themes. Remove dead rules.
2. **Buttons and colours.** One button system: primary, secondary, quiet, danger,
   AI. Solid violet with white text for primary. Clear disabled and focus states.
   Give each status and severity its own hue, taken from colours already in use.
3. **Shared components.** Icon set, logo, confirm dialog, tags, forms, tables,
   empty and loading states.
4. **Navigation shell.** One sticky top bar for all pages, a session header with
   tabs, a single theme button, and no flash of the wrong theme on load.
5. **Entry pages.** Home, Log in, Register.
6. **Workspace pages.** Overview, Sessions, New session, Modules, Scope, Findings,
   Endpoints, Report.
7. **Testing screens.** Module workspace, assistant chat, sandbox, browser explorer.
8. **Content pages.** News and Checklist.
9. **Verify.** Production build, every page in both themes, phone width, contrast
   check, no console errors.

## Colour adjustments (targeted only)

| Use | Before | After | Why |
|---|---|---|---|
| Primary button | `#b96bff` + black text | `#7c3aed` + white text | Same violet family, calmer, readable |
| Secondary text (dark) | `#9a6cff` | `#aea2c8` | Neutral violet-grey |
| Confirmed vulnerability | violet | existing red | Was the same as "completed" |
| Not vulnerable / Active | violet / amber | existing green | Reads as safe / running normally |
| High severity | red | existing orange | Distinct from Critical |
| Low severity | violet | existing blue | Violet stays for actions |
| Phase colours on white | pale | darker shade of the same hue | Contrast |
