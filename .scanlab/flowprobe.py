import urllib.request, urllib.parse, json, sys
B='http://rampart-scan-target:8080'
verifier='scan-verifier-0123456789012345678901234567890123456789'
challenge='CE5kZw2qTYotlXHuS2e4pVY9YzMyhEa9KyqvvfBu2rE'
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None
opener=urllib.request.build_opener(NoRedirect)
def post(path, data, headers=None):
    body=urllib.parse.urlencode(data).encode()
    req=urllib.request.Request(B+path, data=body, headers={'Content-Type':'application/x-www-form-urlencoded', **(headers or {})})
    try:
        return opener.open(req, timeout=10)
    except urllib.error.HTTPError as e:
        return e
def get(path, headers=None):
    req=urllib.request.Request(B+path, headers=headers or {})
    try:
        return opener.open(req, timeout=10)
    except urllib.error.HTTPError as e:
        return e
auth_fields={
 'response_type':'code','client_id':'web','redirect_uri':'http://localhost:3000/cb','scope':'openid email',
 'state':'flowprobe','code_challenge':challenge,'code_challenge_method':'S256'}

# The scanner first proves the browserless post is refused, then uses the real form like a browser.
raw=dict(auth_fields, username='alice', password='scan-password-not-real')
r=post('/realms/demo/protocol/openid-connect/auth', raw)
print('csrfless login status', r.status, 'location', bool(r.headers.get('location')))

query=urllib.parse.urlencode(auth_fields)
page=get('/realms/demo/protocol/openid-connect/auth?'+query)
body=page.read().decode()
print('login page status', page.status, 'has csrf', 'name="csrf"' in body)
cookies=page.headers.get_all('Set-Cookie') or []
preauth=''
for c in cookies:
    first=c.split(';',1)[0]
    if first.startswith('rampart_preauth='):
        preauth=first
import re, html
m=re.search(r'name="csrf" value="([^"]+)"', body)
if not preauth or not m:
    sys.exit('login form did not yield preauth cookie and csrf token')
csrf=html.unescape(m.group(1))
r=post('/realms/demo/protocol/openid-connect/auth', dict(raw, csrf=csrf), {'Cookie':preauth})
print('login status', r.status)
loc=r.headers.get('location','')
print('login redirect has code', 'code=' in loc)
code=urllib.parse.parse_qs(urllib.parse.urlsplit(loc).query).get('code',[''])[0]
if not code: sys.exit('no authorization code')
tok=post('/realms/demo/protocol/openid-connect/token', {'grant_type':'authorization_code','code':code,'redirect_uri':'http://localhost:3000/cb','code_verifier':verifier,'client_id':'web'})
body=tok.read().decode()
print('token status', tok.status)
print('token json keys', sorted(json.loads(body).keys()) if tok.status==200 else body[:100])
if tok.status!=200: sys.exit(1)
tokens=json.loads(body)
replay=post('/realms/demo/protocol/openid-connect/token', {'grant_type':'authorization_code','code':code,'redirect_uri':'http://localhost:3000/cb','code_verifier':verifier,'client_id':'web'})
print('code replay status', replay.status, replay.read().decode()[:80])
ui=get('/realms/demo/protocol/openid-connect/userinfo', {'Authorization':'Bearer '+tokens['access_token']})
print('userinfo status', ui.status, ui.read().decode())
rt=tokens['refresh_token']
r1=post('/realms/demo/protocol/openid-connect/token', {'grant_type':'refresh_token','refresh_token':rt,'client_id':'web'})
print('first refresh status', r1.status)
newrt=json.loads(r1.read()).get('refresh_token') if r1.status==200 else None
reuse=post('/realms/demo/protocol/openid-connect/token', {'grant_type':'refresh_token','refresh_token':rt,'client_id':'web'})
print('refresh reuse status', reuse.status, reuse.read().decode()[:110])
if newrt:
    after=post('/realms/demo/protocol/openid-connect/token', {'grant_type':'refresh_token','refresh_token':newrt,'client_id':'web'})
    print('family revoked after reuse (new token fails)', after.status, after.read().decode()[:100])
