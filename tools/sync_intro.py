"""Turn the one-pager artifact's index.html into the site's root index.html.
usage: python3 tools/sync_intro.py <artifact index.html> [out=index.html]
Strips the artifact wrapper, points assets at /intro/, points portfolio links at /portfolio,
adds the old-link forwarder and Vercel analytics."""
import sys
src, out = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else "index.html")
s = open(src).read()
i = s.lower().find('<!doctype html>', 10)
if i > 0:
    j = s.rfind('</html>', 0, s.rfind('</html>')); s = s[i:j+7]
s = s.replace('url(it.woff2)', 'url(/intro/it.woff2)')
import re
s = re.sub(r'url\((grain|spark\d)\.webp\)', r'url(/intro/\1.webp)', s)
s = s
s = s.replace('"work/', '"/intro/work/').replace("'work/", "'/intro/work/").replace('"art.webp"', '"/intro/art.webp"')
s = s.replace('https://www.madebydammy.xyz/#', '/portfolio#').replace('https://www.madebydammy.xyz/"', '/portfolio"').replace('https://www.madebydammy.xyz/', '/portfolio')
fwd = ('<script>\n/* old links (madebydammy.xyz/#work/..., approval links with ?access=) belong to the full portfolio */\n'
       '(function(){function f(){var h=location.hash,q=location.search;if(/[?&]access=/.test(q)||(h&&h!=="#"&&h!=="#work")){location.replace("/portfolio"+q+h);return true}}f();addEventListener("hashchange",f);})();\n</script>\n')
if 'belong to the full portfolio' not in s:
    k = s.find('<meta charset="utf-8">'); k = s.find('>', k) + 1; s = s[:k] + '\n' + fwd + s[k:]
va = '<script defer src="/_vercel/insights/script.js"></script>\n<script defer src="/_vercel/speed-insights/script.js"></script>\n'
if '/_vercel/insights' not in s:
    k = s.rfind('</body>'); s = s[:k] + va + s[k:]
open(out, 'w').write(s); print('wrote', out, len(s))
