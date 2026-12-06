import base64, hashlib, hmac, html, re, struct, sys, time, urllib.error, urllib.parse, urllib.request

B = 'http://rampart-scan-target:8080'
R = '/realms/demo'
PASSWORD = 'scan-password-not-real'

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

opener = urllib.request.build_opener(NoRedirect)

def request(method, path, data=None, cookie=None, origin=False):
    headers = {}
    body = None
    if data is not None:
        body = urllib.parse.urlencode(data).encode()
        headers['Content-Type'] = 'application/x-www-form-urlencoded'
    if cookie:
        headers['Cookie'] = cookie
    if origin:
        headers['Origin'] = B
    req = urllib.request.Request(B + path, data=body, headers=headers, method=method)
    try:
        return opener.open(req, timeout=10)
    except urllib.error.HTTPError as e:
        return e

def get(path, cookie=None):
    return request('GET', path, cookie=cookie)

def post(path, data, cookie=None, origin=False):
    return request('POST', path, data, cookie, origin)

def text(r):
    return r.read().decode()

def cookie_from(headers, name):
    for c in headers.get_all('Set-Cookie') or []:
        first = c.split(';', 1)[0]
        if first.startswith(name + '='):
            return first
    return None

def hidden(body, name):
    m = re.search(r'name="' + re.escape(name) + r'" value="([^"]+)"', body)
    if not m:
        raise SystemExit('hidden input missing: ' + name)
    return html.unescape(m.group(1))

def totp(secret, at):
    key = base64.b32decode(secret.upper())
    counter = int(at // 30)
    digest = hmac.new(key, struct.pack('>Q', counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    value = struct.unpack('>I', digest[off:off + 4])[0] & 0x7FFFFFFF
    return '%06d' % (value % 1000000)

def wrong_code(secret):
    valid = {totp(secret, time.time() + d * 30) for d in (-1, 0, 1)}
    for n in range(1000000):
        candidate = '%06d' % n
        if candidate not in valid:
            return candidate
    raise AssertionError('unreachable')

def account_password_login():
    r = get(R + '/account')
    body = text(r)
    preauth = cookie_from(r.headers, 'rampart_preauth')
    if r.status != 200 or not preauth:
        raise SystemExit('account login page unavailable')
    csrf = hidden(body, 'csrf')
    return post(R + '/account', {'csrf': csrf, 'username': 'bob', 'password': PASSWORD}, preauth), body

def expect(actual, wanted, label):
    ok = actual in wanted if isinstance(wanted, tuple) else actual == wanted
    print(label, actual, 'OK' if ok else 'FAIL')
    if not ok:
        raise SystemExit(1)

# Sign bob in without a second factor and enroll an authenticator through the real account forms.
r, _ = account_password_login()
expect(r.status, 303, 'initial password login status')
sso = cookie_from(r.headers, 'rampart_sso')
if not sso:
    raise SystemExit('no SSO cookie after initial login')
r = get(R + '/account', sso)
account = text(r)
expect(r.status, 200, 'account page status')
account_csrf = hidden(account, 'csrf')
r = post(R + '/account/totp/start', {'csrf': account_csrf}, sso, origin=True)
enroll = text(r)
expect(r.status, 200, 'enrollment page status')
print('enrollment page has qr', '<svg' in enroll, 'has otpauth', 'otpauth://totp/' in enroll)
secret_m = re.search(r'secret=([A-Z2-7]+)', enroll)
if not secret_m:
    raise SystemExit('otpauth secret missing')
secret = secret_m.group(1)
ticket = hidden(enroll, 'ticket')
r = post(R + '/mfa/enroll', {'ticket': ticket, 'code': totp(secret, time.time())}, sso, origin=True)
recovery_page = text(r)
expect(r.status, 200, 'enrollment activation status')
codes = re.findall(r'<li><code>([^<]+)</code></li>', recovery_page)
print('recovery codes shown', len(codes), 'OK' if len(codes) == 8 else 'FAIL')
if len(codes) != 8:
    raise SystemExit(1)
r = post(R + '/mfa/continue', {'ticket': hidden(recovery_page, 'ticket')}, sso, origin=True)
expect(r.status, 303, 'recovery continue status')

# Password login now stops at MFA; wrong, replayed and recovery codes behave as required.
def challenge():
    r, _ = account_password_login()
    body = text(r)
    if r.status != 200 or 'Two-factor sign-in' not in body:
        print('password login challenge status', r.status, 'FAIL')
        raise SystemExit(1)
    print('password login challenge status', r.status, 'OK')
    return body

page = challenge()
r = post(R + '/mfa/verify', {'ticket': hidden(page, 'ticket'), 'code': wrong_code(secret)})
expect(r.status, 401, 'wrong authenticator code status')

good = totp(secret, time.time() + 30)
page = challenge()
r = post(R + '/mfa/verify', {'ticket': hidden(page, 'ticket'), 'code': good})
expect(r.status, 303, 'fresh authenticator code status')
page = challenge()
r = post(R + '/mfa/verify', {'ticket': hidden(page, 'ticket'), 'code': good})
expect(r.status, 401, 'replayed authenticator code status')

page = challenge()
r = post(R + '/mfa/verify', {'ticket': hidden(page, 'ticket'), 'code': codes[0]})
expect(r.status, 303, 'first recovery code status')
page = challenge()
r = post(R + '/mfa/verify', {'ticket': hidden(page, 'ticket'), 'code': codes[0]})
expect(r.status, 401, 'replayed recovery code status')
print('totpprobe complete')
