# SecureScope Figma handoff specification

Figma integration was unavailable in this workspace. The implementation is the
local source of truth until a Figma file is connected.

## Frames

- Desktop: 1440 x 900, 238 px sidebar, 34 px page gutters
- Tablet: 768 px, collapsible navigation
- Mobile: 390 px, 22 px auth gutters and 18 px workspace gutters

## Foundation tokens (dark-first)

| Token | Value |
|---|---|
| Midnight navy | `#0B1020` |
| Deep surface | `#11182B` |
| Raised surface | `#171F35` |
| Electric violet | `#635BFF` |
| Cyber cyan | `#00D4FF` |
| Lavender | `#A78BFA` |
| Success | `#16C79A` |
| Warning | `#F4B860` |
| Error | `#FF7185` |
| Informational | `#60A5FA` |
| Border | `#252E46` |
| Radius (small) | `9 px` |
| Radius (card) | `14 px` |
| Radius (modal) | `18 px` |
| Card shadow | `0 16px 38px rgba(0,0,0,.18)` |

## Typography

- Display: Manrope 600/700/800
- Body: DM Sans 400/500/600/700
- H1: 28 px desktop, 23 px mobile
- Body: 13 px
- Metadata: 9-11 px

## Components

Build reusable variants for primary, secondary, icon, navigation, metric card,
data table, finding severity badge, modal, input, alert, score ring, empty,
loading, and success states. The sign-in hero uses a CSS 3D shield with pointer
tilt on desktop, soft orbit lighting, and low-motion fallbacks. Route and card
transitions are restrained; honor `prefers-reduced-motion`.

Dashboard visualizations show explicit empty states until real scan data exists.
Do not populate chart bars, scores, assets, or finding counts with sample data
without clearly labeling it as a demo.
