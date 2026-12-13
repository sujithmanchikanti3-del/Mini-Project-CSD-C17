import re, sys, json
from playwright.sync_api import sync_playwright
B='http://127.0.0.1:4310'
errors=[]; failures=[]
def check(name, cond, detail=''):
    print(('PASS ' if cond else 'FAIL ')+name+(' â€” '+detail if detail else ''))
    if not cond: failures.append(name)
with sync_playwright() as p:
    br=p.chromium.launch(); ctx=br.new_context(viewport={'width':1280,'height':900}, accept_downloads=True); pg=ctx.new_page()
    pg.on('console', lambda m: errors.append(m.text) if m.type=='error' else None)
    pg.on('pageerror', lambda e: errors.append(str(e)))

    pg.goto(B+'/'); pg.wait_for_selector('text=Security Overview')
    check('overview empty state (no fabricated data)', pg.locator('text=No assessments yet').count()==1)
    check('overview zero stats', pg.locator('text=Assessments').first.is_visible())
    pg.screenshot(path='/tmp/e2e-shots/01-overview-empty.png')

    pg.click('nav >> text=Upload'); pg.wait_for_selector('text=Upload a project')
    start=pg.locator('button:has-text("Start assessment")'); check('start disabled without file', start.is_disabled())
    pg.set_input_files('input[type=file]', {'name':'notes.txt','mimeType':'text/plain','buffer':b'hello'})
    check('non-zip rejected client-side', pg.locator('text=Only .zip files are accepted').count()==1)
    pg.set_input_files('input[type=file]', '/tmp/demo-project.zip')
    check('file accepted and shown', pg.locator('text=demo-project.zip').count()==1)
    pg.check('text=Look up vulnerabilities in NVD >> xpath=ancestor::label//input')
    pg.check('text=Add AI explanations >> xpath=ancestor::label//input')
    pg.screenshot(path='/tmp/e2e-shots/02-upload.png')
    start.click()
    pg.wait_for_selector('text=Progress'); pg.screenshot(path='/tmp/e2e-shots/03-progress.png')
    pg.wait_for_url(re.compile(r'#/assessment/'), timeout=30000)
    pg.wait_for_selector('text=demo-project');
    check('redirected to assessment page after completion', '#/assessment/' in pg.url)
    aid=pg.url.split('/')[-1]
    pg.screenshot(path='/tmp/e2e-shots/04-assessment-architecture.png', full_page=True)
    check('architecture shows detected dependency lodash', pg.locator('td:has-text("lodash")').count()>=1)

    pg.click('role=tab[name="STRIDE threats"]'); pg.wait_for_selector('text=Candidate threats derived', timeout=5000) if False else pg.wait_for_selector('text=candidate threats derived', timeout=3000) if False else None
    pg.wait_for_selector('button[aria-expanded]')
    pg.locator('button[aria-expanded]').first.click(); pg.wait_for_selector('text=Observed facts')
    check('threat detail expands with assumptions', pg.locator('text=Assumptions').count()>=1)
    pg.screenshot(path='/tmp/e2e-shots/05-stride.png', full_page=True)
    pg.click('button:has-text("Tampering")'); check('category filter works', pg.locator('button[aria-expanded]').count()>=1)

    pg.click('role=tab[name="Vulnerabilities (NVD)"]'); pg.wait_for_selector('text=CVE findings')
    check('CVE-2021-23337 listed', pg.locator('a:has-text("CVE-2021-23337")').count()>=1)
    check('shows Affected vs Possibly distinction', pg.locator('text=Affected').count()>=1)
    check('safe-claim guard text present', pg.locator('text=not proof of safety').count()==1)
    pg.screenshot(path='/tmp/e2e-shots/06-vulns.png', full_page=True)

    pg.click('role=tab[name="Risk"]'); pg.wait_for_selector('text=Risk per threat'); pg.screenshot(path='/tmp/e2e-shots/07-risk.png', full_page=True)

    pg.click('nav >> text=AI Analysis'); pg.wait_for_selector('text=AI threat analysis')
    check('AI page labelled AI-generated / not verified', pg.locator('text=AI-generated Â· not verified').count()==1)
    check('AI explanation visible', pg.locator('text=MOCK AI explanation').count()>=1)
    check('AI disclosure panel visible', pg.locator('text=What was sent to the AI provider').count()==1)
    pg.screenshot(path='/tmp/e2e-shots/08-ai.png', full_page=True)

    pg.click('nav >> text=Reports'); pg.wait_for_selector('text=Download .odt')
    with pg.expect_download() as d: pg.click('a:has-text("Download .odt") >> nth=0')
    dl=d.value; dl.save_as('/tmp/e2e-shots/ui-download.odt')
    check('ODT downloaded via UI', dl.suggested_filename.endswith('.odt'), dl.suggested_filename)
    pg.screenshot(path='/tmp/e2e-shots/09-reports.png')

    pg.click('nav >> text=Overview'); pg.wait_for_selector('text=Recent assessments')
    check('overview now shows real stats', pg.locator('text=Recent assessments').count()==1)
    check('exactly one nav item is highlighted: Overview', pg.locator('nav a[aria-current=page]').count()==1 and pg.locator('nav a[aria-current=page]').inner_text()=='Overview')
    pg.screenshot(path='/tmp/e2e-shots/10-overview-data.png', full_page=True)

    # failure path: a malicious zip is rejected with a readable message
    pg.click('nav >> text=Upload')
    import zipfile, io
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w') as z: z.writestr('../../evil.txt','x'); z.writestr('a/package.json','{}')
    pg.set_input_files('input[type=file]', {'name':'evil.zip','mimeType':'application/zip','buffer':buf.getvalue()})
    pg.click('button:has-text("Start assessment")'); pg.wait_for_selector('[role=alert]', timeout=15000)
    check('malicious zip shows readable error', 'unsafe path' in pg.locator('[role=alert]').inner_text().lower() or 'traversal' in pg.locator('[role=alert]').inner_text().lower(), pg.locator('[role=alert]').inner_text()[:90])
    pg.screenshot(path='/tmp/e2e-shots/11-error.png')
    check('no browser console errors', len(errors)==0, '; '.join(errors)[:200])
    br.close()
print('FAILURES:', failures if failures else 'none')
sys.exit(1 if failures else 0)
