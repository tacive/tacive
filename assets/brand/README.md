# `tacive` Brand Assets

Pixel-perfect SVG brand system for **tacive** (`shape-rendering="crispEdges"`).

## Files

| File | Use |
|---|---|
| `tacive-outlet.svg` | Clean standalone outlet mascot (bolt off, seamless top-right corner). |
| `tacive-outlet-spark.svg` | Outlet mascot + toggleable `<g id="bolt">` layer for dark backgrounds. |
| `tacive-outlet-spark-light.svg` | Outlet mascot + 1px `#1E2530`-outlined `<g id="bolt">` layer for light backgrounds. |
| `tacive-bolt.svg` | Standalone mint-cyan pixel bolt for dark backgrounds (badges, indicators, loaders). |
| `tacive-bolt-light.svg` | Standalone pixel bolt with 1px `#1E2530` outline for light backgrounds. |
| `tacive-lockup-dark.svg` | Full horizontal lockup (icon + Tight Bold `tacive` wordmark in `#F3EFE6`). |
| `tacive-lockup-light.svg` | Full horizontal lockup (icon + outlined bolt + Tight Bold `tacive` wordmark in `#1E2530`). |
| `tacive-favicon.svg` | Square `#0D1117` rounded app icon / browser favicon. |
| `tacive-sprites.svg` | Composable animation SVG with toggleable layers (`#frame-idle`, `#frame-blink`, `#frame-active`, `#frame-tripped`, `#bolt`, `#bolt-outline`, `#bolt-tripped`). |
| `tacive-plug.svg` | Standalone faceless 16-bit pixel plug sprite for website marketing animations. |
| `tacive-github-avatar.png` | Square `1024×1024` full-bleed `#0D1117` PNG for GitHub organization / profile avatars. |
| `tacive-github-social-preview.png` | `1280×640` `#0D1117` PNG for GitHub repository social preview (Open Graph). |

## Color Tokens

| Role | Hex |
|---|---|
| Dark Canvas | `#0D1117` |
| Light Canvas | `#FAF8F5` |
| Ink / Outline / Face | `#1E2530` |
| Faceplate Cream | `#EAE4D3` (highlight `#F4EFE1`, bevel `#C0B7A4`) |
| Coral Blush | `#F28B70` |
| Spark Cyan | `#00E8C6` (core `#A5FFF3`) |
| Tripped Spark | `#F97316` (core `#FDE047`) |

## Toggling the Bolt / States (CSS)

In `tacive-outlet-spark.svg` or `tacive-sprites.svg`, toggle the bolt layer directly via CSS or JS:

```css
/* Hide bolt cleanly (top-right faceplate corner underneath is seamless) */
svg #bolt { display: none; }

/* Occasional idle spark animation */
@keyframes tacive-spark {
  0%, 78%   { opacity: 0; }
  80%, 84%  { opacity: 1; }
  86%       { opacity: 0.25; }
  88%, 94%  { opacity: 1; }
  97%, 100% { opacity: 0; }
}
svg.auto-spark #bolt {
  animation: tacive-spark 3.6s steps(1, end) infinite;
}
```
