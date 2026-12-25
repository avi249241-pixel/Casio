import os,sys,json,time,socket,subprocess,tempfile,glob,urllib.request
from pathlib import Path


app=Path(__file__).resolve().parent
tmp=tempfile.TemporaryDirectory()
root=Path(tmp.name)
cwd=root
import importlib
sync_playwright=importlib.import_module("playwright.sync_api").sync_playwright
errors=[]
def check(label,ok):
 if not ok: raise AssertionError(label)
 print('PASS',label)
src=root/'voice_inbox.jsonl'
db=root/'label.db'
def row(cmd,t=1750000000):
 return json.dumps(dict(ts=t,command=cmd,status='pending'))+'\n'
records=row('Duplicate reminder')*2+row('Find blue notebook',1760000000)+row('Read <b>budget</b> ✓',1770000000)+'broken\n'
src.write_text(records,encoding='utf8')
def start():
 global proc,url
 with socket.socket() as s:
  s.bind(('127.0.0.1',0)); port=s.getsockname()[1]
 url='http://127.0.0.1:'+str(port)
 proc=subprocess.Popen([sys.executable,'-B',str(app/'app.py'),'--port',str(port),'--inbox',str(src),'--db',str(db)],cwd=root,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 for i in range(100):
  if proc.poll()!=None:raise Exception('startup failed')
  try:urllib.request.urlopen(url,timeout=1).close();return
  except:time.sleep(.1)
 raise Exception('not ready')
def stop():
 proc.terminate();proc.wait(timeout=5)
def shot(width):
 page.set_viewport_size(dict(width=width,height=850));page.wait_for_timeout(300)
 check('layout '+str(width),page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
 page.screenshot(path=str(cwd/f'shot{width}.png'))
start()
try:
 with sync_playwright() as p:
  bins=glob.glob(os.getenv('LOCALAPPDATA','')+'/ms-playwright/chromium_headless_shell-*/**/chrome-headless-shell.exe',recursive=True)
  b=p.chromium.launch(executable_path=sorted(bins)[-1] if bins else None)
  page=b.new_page();page.set_default_timeout(3000)
  page.on('pageerror',lambda e:errors.append(str(e)))
  page.goto(url);page.wait_for_timeout(500)
  shot(1440);shot(390)
  text=lambda:page.locator('body').inner_text()
  wait=lambda:page.wait_for_timeout(500)
  assert 'Read <b>budget</b>' in text() and 'Duplicate reminder' in text()
  btn=page.get_by_text('Mark reviewed',exact=True)
  assert btn.count()==4
  btn.last.click();wait()
  check('duplicate updated',btn.count()==3)
  stop();start();page.goto(url);wait()
  check('restart',btn.count()==3)
  search=page.locator('#search-input')
  search.fill('blue notebook');wait()
  check('filter',btn.count()==1 and 'Duplicate reminder' not in text())
  search.fill('');wait()
  page.evaluate("""()=>{const f=window.fetch;window.fetch=async(...args)=>{const r=await f(...args);await new Promise(res=>setTimeout(res,500));return r}}""")
  search.fill('blue');page.wait_for_timeout(235);search.fill('Duplicate');page.wait_for_timeout(1700)
  check('racing search', 'Duplicate reminder' in text() and 'Find blue notebook' not in text())
  page.reload();wait()
  page.evaluate("""()=>{const el=document.querySelector('#search-input');el.value="blue";el.dispatchEvent(new Event('input'));document.querySelector('#search-clear').click()}""")
  wait();check('immediate clear',search.input_value()=='' and 'Duplicate reminder' in text())
  page.reload();wait()
  assert src.read_text(encoding='utf8')==records
  with src.open('a',encoding='utf8') as f:f.write(row('Appended '+('x'*700)))
  page.locator('#refresh-btn').click();wait()
  check('append','Appended' in text() and btn.count()==4)
  shot(390)
  src.rename(root/'away')
  page.locator('#refresh-btn').click();wait()
  check('missing file','Inbox file not found' in text())
  (root/'away').rename(src);page.locator('#refresh-btn').click();wait()
  check('recovery','Appended' in text())
  page.get_by_role('button',name='Undo review for line 1',exact=True).click();wait()
  check('undo',btn.count()==5)
  page.keyboard.press('/');check('search shortcut',search.evaluate("el=>document.activeElement===el"))
  page.keyboard.press('Escape')
  page.locator('#refresh-btn').click();wait()
  check('rendered literal',page.locator('b').filter(has_text="budget").count()==0)
  assert src.read_text(encoding='utf8')==records+row('Appended '+('x'*700))
  print('source unchanged')
  check('no page errors',not errors)
  b.close()
finally:
 stop()

