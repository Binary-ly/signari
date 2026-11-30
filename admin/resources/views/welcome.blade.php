<!DOCTYPE html>
{{--
    The console's front door: whose console this is, and the way in.

    Self-contained on purpose. No Vite bundle and no font helper, so nothing is
    built and nothing is fetched from another origin: the styles are inline
    (the console's policy allows inline styles), Instrument Sans is the vendored
    copy in public/fonts/instrument-sans/, and the wordmark is drawn inline, the
    positive drawing in light and the reversed one in dark.
--}}
<html lang="{{ str_replace('_', '-', app()->getLocale()) }}">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <meta name="theme-color" content="#ffffff" media="(prefers-color-scheme: light)">
        <meta name="theme-color" content="#0a0a0a" media="(prefers-color-scheme: dark)">
        <title>Signari console</title>
        <link rel="icon" href="{{ asset('favicon.svg') }}" type="image/svg+xml">
        <link rel="stylesheet" href="{{ asset('fonts/instrument-sans/index.css') }}">
        <style>
            :root { color-scheme: light dark; --bg: #fafafa; --text: #171717; --muted: #737373; --line: #e5e5e5; --dot: #e5e5e5; --btn-bg: #171717; --btn-fg: #ffffff; }
            @media (prefers-color-scheme: dark) {
                :root { --bg: #0a0a0a; --text: #fafafa; --muted: #a3a3a3; --line: #262626; --dot: #262626; --btn-bg: #fafafa; --btn-fg: #0a0a0a; }
            }
            *, *::before, *::after { box-sizing: border-box; }
            body {
                margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
                padding: 3rem 1.25rem; color: var(--text);
                background-color: var(--bg); background-image: radial-gradient(circle at 1px 1px, var(--dot) 1px, transparent 0); background-size: 18px 18px;
                font: 400 1rem/1.55 'Instrument Sans', ui-sans-serif, system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif;
                -webkit-font-smoothing: antialiased;
            }
            main { width: 100%; max-width: 30rem; text-align: center; }
            .mark { display: block; width: 9rem; height: auto; color: var(--text); margin: 0 auto 2rem; }
            .mark .d { display: none; }
            @media (prefers-color-scheme: dark) { .mark .l { display: none; } .mark .d { display: inline; } }
            .rule { display: none; }
            h1 { margin: 0; font-size: 2.75rem; line-height: 1.05; font-weight: 500; letter-spacing: -0.04em; }
            p { margin: 0.75rem 0 0; color: var(--muted); }
            .btn {
                display: inline-block; margin-top: 2rem; padding: 0.625rem 1.25rem;
                font-weight: 500; text-decoration: none; color: var(--btn-fg); background: var(--btn-bg); border-radius: 8px;
            }
            .btn:hover { opacity: 0.88; }
            .btn:focus-visible { outline: 2px solid var(--text); outline-offset: 2px; }
        </style>
    </head>
    <body>
        <main>
            <svg class="mark" viewBox="0 -1298 4907 1658" role="img" aria-label="Signari"><g class="l"><path fill="#C8102E" d="M1771 150C1742 199 1683 222 1575 222H1502C1039 222 575 231 112 248L0 360H1575C1736 360 1834 330 1889 269L1771 150Z"/><path fill="currentColor" d="M635 -705C635 -918 523 -1025 339 -1025C110 -1025 16 -859 16 -715C16 -560 126 -504 306 -435C427 -388 501 -354 501 -290C501 -250 473 -113 326 -113C232 -113 164 -169 164 -300H0C0 -84 131 25 326 25C576 25 665 -155 665 -290C665 -444 549 -502 359 -575C248 -618 180 -650 180 -715C180 -762 215 -887 339 -887C421 -887 471 -832 471 -705H635ZM774 0H934V-1000H774V0ZM774 -1138H934V-1298H774V-1138ZM1955 30V-1000H1505C1145 -1000 1055 -832 1055 -500C1055 -151 1206 25 1505 25C1626 25 1723 -4 1795 -61V30C1795 85 1787 128 1765 159L1882 276C1937 221 1955 140 1955 30ZM1795 -885V-177C1741 -134 1666 -113 1568 -113C1326 -113 1221 -230 1221 -500C1221 -753 1326 -862 1568 -862H1772L1795 -885ZM2115 0H2275V-812C2338 -863 2536 -887 2610 -887C2762 -887 2775 -788 2775 -559V0H2935V-555C2935 -867 2882 -1025 2618 -1025C2498 -1025 2352 -992 2275 -927V-1000H2115V0ZM3944 0V-1000H3494C3134 -1000 3044 -832 3044 -500C3044 -151 3195 25 3494 25C3615 25 3712 -4 3784 -61V0H3944ZM3784 -885V-177C3730 -134 3655 -113 3557 -113C3315 -113 3210 -230 3210 -500C3210 -753 3315 -862 3557 -862H3761L3784 -885ZM4104 0H4264V-812C4302 -863 4362 -887 4414 -887C4453 -887 4472 -874 4490 -845H4638C4602 -965 4521 -1025 4424 -1025C4353 -1025 4306 -992 4264 -927V-1000H4104V0ZM4747 0H4907V-1000H4747V0ZM4747 -1138H4907V-1298H4747V-1138Z"/></g><g class="d"><path fill="#C8102E" d="M1769 154C1740 203 1680 226 1570 226H1497C1034 226 572 234 109 251L0 360H1570C1731 360 1829 330 1884 269L1769 154Z"/><path fill="currentColor" d="M635 -705C635 -918 523 -1025 339 -1025C109 -1025 16 -856 16 -715C16 -562 126 -506 306 -437C430 -389 506 -355 506 -290C506 -250 477 -109 326 -109C229 -109 159 -167 159 -300H0C0 -84 132 25 326 25C577 25 665 -158 665 -290C665 -442 549 -500 359 -573C245 -617 175 -649 175 -715C175 -762 210 -891 339 -891C424 -891 476 -835 476 -705H635ZM774 0H929V-1000H774V0ZM774 -1138H929V-1293H774V-1138ZM1950 30V-1000H1500C1140 -1000 1050 -832 1050 -500C1050 -151 1201 25 1500 25C1624 25 1722 -5 1795 -65V30C1795 87 1787 131 1764 162L1877 276C1932 221 1950 140 1950 30ZM1795 -889V-175C1740 -130 1664 -109 1563 -109C1317 -109 1211 -227 1211 -500C1211 -756 1317 -866 1563 -866H1772L1795 -889ZM2110 0H2265V-810C2327 -866 2523 -891 2603 -891C2761 -891 2775 -791 2775 -559V0H2930V-555C2930 -867 2875 -1025 2611 -1025C2488 -1025 2342 -991 2265 -923V-1000H2110V0ZM3939 0V-1000H3489C3129 -1000 3039 -832 3039 -500C3039 -151 3190 25 3489 25C3613 25 3711 -5 3784 -65V0H3939ZM3784 -889V-175C3729 -130 3653 -109 3552 -109C3306 -109 3200 -227 3200 -500C3200 -756 3306 -866 3552 -866H3761L3784 -889ZM4099 0H4254V-810C4292 -865 4351 -891 4406 -891C4448 -891 4469 -876 4489 -845H4632C4596 -965 4513 -1025 4416 -1025C4343 -1025 4296 -991 4254 -923V-1000H4099V0ZM4741 0H4896V-1000H4741V0ZM4741 -1138H4896V-1293H4741V-1138Z"/></g></svg>
            <hr class="rule">
            <h1>Console</h1>
            <p>The administration console for this Signari server.</p>
            <a class="btn" href="{{ url('/admin') }}">Sign in to the console</a>
        </main>
    </body>
</html>
