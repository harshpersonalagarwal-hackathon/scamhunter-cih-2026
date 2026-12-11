import sys, http.server, threading, functools
from playwright.sync_api import sync_playwright
H=functools.partial(http.server.SimpleHTTPRequestHandler, directory='/home/claude/three')
srv=http.server.ThreadingHTTPServer(('127.0.0.1',8765),H); threading.Thread(target=srv.serve_forever,daemon=True).start()
names=sys.argv[1:]
with sync_playwright() as p:
    b=p.chromium.launch(args=['--use-gl=angle','--use-angle=swiftshader','--enable-unsafe-swiftshader','--ignore-gpu-blocklist'])
    pg=b.new_page(viewport={'width':900,'height':900})
    pg.on('console',lambda m: print(m.text) if m.type=='error' else None); pg.on('pageerror',lambda e:print('ERR',e))
    for n in names:
        pg.goto(f'http://127.0.0.1:8765/render.html?i={n}'); pg.wait_for_function('window.done===true',timeout=60000)
        pg.locator('canvas').screenshot(path=f'out/{n}.png',omit_background=True); print('ok',n)
    b.close()
srv.shutdown()
