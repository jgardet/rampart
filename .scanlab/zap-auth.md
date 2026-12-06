# ZAP Scanning Report

ZAP by [Checkmarx](https://checkmarx.com/).


## Summary of Alerts

| Risk Level | Number of Alerts |
| --- | --- |
| High | 0 |
| Medium | 1 |
| Low | 1 |
| Informational | 7 |




## Insights

| Level | Reason | Site | Description | Statistic |
| --- | --- | --- | --- | --- |
| Medium | Exceeded High | http://rampart-scan-target:8080 | Percentage of responses with status code 4xx | 52 % |
| Low | Warning |  | ZAP warnings logged - see the zap.log file for details | 25    |
| Low | Exceeded Low |  | Percentage of network failures | 5 % |
| Info | Informational | http://rampart-scan-target:8080 | Percentage of responses with status code 2xx | 25 % |
| Info | Informational | http://rampart-scan-target:8080 | Percentage of responses with status code 3xx | 22 % |
| Info | Informational | http://rampart-scan-target:8080 | Percentage of endpoints with content type text/html | 25 % |
| Info | Informational | http://rampart-scan-target:8080 | Percentage of endpoints with method GET | 100 % |
| Info | Informational | http://rampart-scan-target:8080 | Count of total endpoints | 4    |







## Alerts

| Name | Risk Level | Number of Instances |
| --- | --- | --- |
| CSP: Failure to Define Directive with No Fallback | Medium | 1 |
| Timestamp Disclosure - Unix | Low | 1 |
| Cookie Slack Detector | Informational | 1 |
| Modern Web Application | Informational | 1 |
| Non-Storable Content | Informational | 1 |
| Session Management Response Identified | Informational | 1 |
| Storable and Cacheable Content | Informational | 3 |
| User Agent Fuzzer | Informational | Systemic |
| User Controllable HTML Element Attribute (Potential XSS) | Informational | 7 |




## Alert Detail



### [ CSP: Failure to Define Directive with No Fallback ](https://www.zaproxy.org/docs/alerts/10055/)



##### Medium (High)

### Description

The Content Security Policy fails to define one of the directives that has no fallback. Missing/excluding them is the same as allowing anything.

* URL: http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth%3Fresponse_type=code&client_id=web&redirect_uri=http%253A%252F%252Flocalhost%253A3000%252Fcb&scope=openid&state=scanstate&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256
  * Node Name: `http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth (client_id,code_challenge,code_challenge_method,redirect_uri,response_type,scope,state)`
  * Method: `GET`
  * Parameter: `content-security-policy`
  * Attack: ``
  * Evidence: `default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'sha256-RfA/Bb9SFKbtKsi/YHwe9QjVOUPVlZNifqNGOd6+gOs='; frame-ancestors 'none'; base-uri 'none'`
  * Other Info: `The directive(s): form-action is/are among the directives that do not fallback to default-src.`


Instances: 1

### Solution

Ensure that your web server, application server, load balancer, etc. is properly configured to set the Content-Security-Policy header.

### Reference


* [ https://www.w3.org/TR/CSP/ ](https://www.w3.org/TR/CSP/)
* [ https://caniuse.com/#search=content+security+policy ](https://caniuse.com/#search=content+security+policy)
* [ https://content-security-policy.com/ ](https://content-security-policy.com/)
* [ https://github.com/HtmlUnit/htmlunit-csp ](https://github.com/HtmlUnit/htmlunit-csp)
* [ https://web.dev/articles/csp#resource-options ](https://web.dev/articles/csp#resource-options)


#### CWE Id: [ 693 ](https://cwe.mitre.org/data/definitions/693.html)


#### WASC Id: 15

#### Source ID: 3

### [ Timestamp Disclosure - Unix ](https://www.zaproxy.org/docs/alerts/10096/)



##### Low (Low)

### Description

A timestamp was disclosed by the application/web server. - Unix

* URL: http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth%3Fresponse_type=code&client_id=web&redirect_uri=http%253A%252F%252Flocalhost%253A3000%252Fcb&scope=openid&state=scanstate&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256
  * Node Name: `http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth (client_id,code_challenge,code_challenge_method,redirect_uri,response_type,scope,state)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `1796554965`
  * Other Info: `1796554965, which evaluates to: 2026-12-06 11:02:45.`


Instances: 1

### Solution

Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.

### Reference


* [ https://cwe.mitre.org/data/definitions/200.html ](https://cwe.mitre.org/data/definitions/200.html)


#### CWE Id: [ 497 ](https://cwe.mitre.org/data/definitions/497.html)


#### WASC Id: 13

#### Source ID: 3

### [ Cookie Slack Detector ](https://www.zaproxy.org/docs/alerts/90027/)



##### Informational (Low)

### Description

Repeated GET requests: drop a different cookie each time, followed by normal request with all cookies to stabilize session, compare responses against original baseline GET. This can reveal areas where cookie based authentication/attributes are not actually enforced.

* URL: http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth%3Fresponse_type=code&client_id=web&redirect_uri=http%253A%252F%252Flocalhost%253A3000%252Fcb&scope=openid&state=scanstate&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256
  * Node Name: `http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth (client_id,code_challenge,code_challenge_method,redirect_uri,response_type,scope,state)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: ``
  * Other Info: `Cookies that don't have expected effects can reveal flaws in application logic. In the worst case, this can reveal where authentication via cookie token(s) is not actually enforced.
These cookies affected the response: 
These cookies did NOT affect the response: rampart_preauth
`


Instances: 1

### Solution



### Reference


* [ https://cwe.mitre.org/data/definitions/205.html ](https://cwe.mitre.org/data/definitions/205.html)


#### CWE Id: [ 205 ](https://cwe.mitre.org/data/definitions/205.html)


#### WASC Id: 45

#### Source ID: 1

### [ Modern Web Application ](https://www.zaproxy.org/docs/alerts/10109/)



##### Informational (Medium)

### Description

The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.

* URL: http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth%3Fresponse_type=code&client_id=web&redirect_uri=http%253A%252F%252Flocalhost%253A3000%252Fcb&scope=openid&state=scanstate&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256
  * Node Name: `http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth (client_id,code_challenge,code_challenge_method,redirect_uri,response_type,scope,state)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `<script src="/realms/demo/static/passkey.js" defer></script>`
  * Other Info: `No links have been found while there are scripts, which is an indication that this is a modern web application.`


Instances: 1

### Solution

This is an informational alert and so no changes are required.

### Reference




#### Source ID: 3

### [ Non-Storable Content ](https://www.zaproxy.org/docs/alerts/10049/)



##### Informational (Medium)

### Description

The response contents are not storable by caching components such as proxy servers. If the response does not contain sensitive, personal or user-specific information, it may benefit from being stored and cached, to improve performance.

* URL: http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth%3Fresponse_type=code&client_id=web&redirect_uri=http%253A%252F%252Flocalhost%253A3000%252Fcb&scope=openid&state=scanstate&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256
  * Node Name: `http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth (client_id,code_challenge,code_challenge_method,redirect_uri,response_type,scope,state)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `no-store`
  * Other Info: ``


Instances: 1

### Solution

The content may be marked as storable by ensuring that the following conditions are satisfied:
The request method must be understood by the cache and defined as being cacheable ("GET", "HEAD", and "POST" are currently defined as cacheable)
The response status code must be understood by the cache (one of the 1XX, 2XX, 3XX, 4XX, or 5XX response classes are generally understood)
The "no-store" cache directive must not appear in the request or response header fields
For caching by "shared" caches such as "proxy" caches, the "private" response directive must not appear in the response
For caching by "shared" caches such as "proxy" caches, the "Authorization" header field must not appear in the request, unless the response explicitly allows it (using one of the "must-revalidate", "public", or "s-maxage" Cache-Control response directives)
In addition to the conditions above, at least one of the following conditions must also be satisfied by the response:
It must contain an "Expires" header field
It must contain a "max-age" response directive
For "shared" caches such as "proxy" caches, it must contain a "s-maxage" response directive
It must contain a "Cache Control Extension" that allows it to be cached
It must have a status code that is defined as cacheable by default (200, 203, 204, 206, 300, 301, 404, 405, 410, 414, 501).

### Reference


* [ https://datatracker.ietf.org/doc/html/rfc7234 ](https://datatracker.ietf.org/doc/html/rfc7234)
* [ https://datatracker.ietf.org/doc/html/rfc7231 ](https://datatracker.ietf.org/doc/html/rfc7231)
* [ https://www.w3.org/Protocols/rfc2616/rfc2616-sec13.html ](https://www.w3.org/Protocols/rfc2616/rfc2616-sec13.html)


#### CWE Id: [ 524 ](https://cwe.mitre.org/data/definitions/524.html)


#### WASC Id: 13

#### Source ID: 3

### [ Session Management Response Identified ](https://www.zaproxy.org/docs/alerts/10112/)



##### Informational (Medium)

### Description

The given response has been identified as containing a session management token. The 'Other Info' field contains a set of header tokens that can be used in the Header Based Session Management Method. If the request is in a context which has a Session Management Method set to "Auto-Detect" then this rule will change the session management to use the tokens identified.

* URL: http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth%3Fresponse_type=code&client_id=web&redirect_uri=http%253A%252F%252Flocalhost%253A3000%252Fcb&scope=openid&state=scanstate&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256
  * Node Name: `http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth (client_id,code_challenge,code_challenge_method,redirect_uri,response_type,scope,state)`
  * Method: `GET`
  * Parameter: `rampart_preauth`
  * Attack: ``
  * Evidence: `rampart_preauth`
  * Other Info: `cookie:rampart_preauth`


Instances: 1

### Solution

This is an informational alert rather than a vulnerability and so there is nothing to fix.

### Reference


* [ https://www.zaproxy.org/docs/desktop/addons/authentication-helper/session-mgmt-id/ ](https://www.zaproxy.org/docs/desktop/addons/authentication-helper/session-mgmt-id/)



#### Source ID: 3

### [ Storable and Cacheable Content ](https://www.zaproxy.org/docs/alerts/10049/)



##### Informational (Medium)

### Description

The response contents are storable by caching components such as proxy servers, and may be retrieved directly from the cache, rather than from the origin server by the caching servers, in response to similar requests from other users. If the response data is sensitive, personal or user-specific, this may result in sensitive information being leaked. In some cases, this may even result in a user gaining complete control of the session of another user, depending on the configuration of the caching components in use in their environment. This is primarily an issue where "shared" caching servers such as "proxy" caches are configured on the local network. This configuration is typically found in corporate or educational environments, for instance.

* URL: http://rampart-scan-target:8080/
  * Node Name: `http://rampart-scan-target:8080/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: ``
  * Other Info: `In the absence of an explicitly specified caching lifetime directive in the response, a liberal lifetime heuristic of 1 year was assumed. This is permitted by rfc7234.`
* URL: http://rampart-scan-target:8080/robots.txt
  * Node Name: `http://rampart-scan-target:8080/robots.txt`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: ``
  * Other Info: `In the absence of an explicitly specified caching lifetime directive in the response, a liberal lifetime heuristic of 1 year was assumed. This is permitted by rfc7234.`
* URL: http://rampart-scan-target:8080/sitemap.xml
  * Node Name: `http://rampart-scan-target:8080/sitemap.xml`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: ``
  * Other Info: `In the absence of an explicitly specified caching lifetime directive in the response, a liberal lifetime heuristic of 1 year was assumed. This is permitted by rfc7234.`


Instances: 3

### Solution

Validate that the response does not contain sensitive, personal or user-specific information. If it does, consider the use of the following HTTP response headers, to limit, or prevent the content being stored and retrieved from the cache by another user:
Cache-Control: no-cache, no-store, must-revalidate, private
Pragma: no-cache
Expires: 0
This configuration directs both HTTP 1.0 and HTTP 1.1 compliant caching servers to not store the response, and to not retrieve the response (without validation) from the cache, in response to a similar request.

### Reference


* [ https://datatracker.ietf.org/doc/html/rfc7234 ](https://datatracker.ietf.org/doc/html/rfc7234)
* [ https://datatracker.ietf.org/doc/html/rfc7231 ](https://datatracker.ietf.org/doc/html/rfc7231)
* [ https://www.w3.org/Protocols/rfc2616/rfc2616-sec13.html ](https://www.w3.org/Protocols/rfc2616/rfc2616-sec13.html)


#### CWE Id: [ 524 ](https://cwe.mitre.org/data/definitions/524.html)


#### WASC Id: 13

#### Source ID: 3

### [ User Agent Fuzzer ](https://www.zaproxy.org/docs/alerts/10104/)



##### Informational (Medium)

### Description

Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.

* URL: http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth%3Fresponse_type=code&client_id=web&redirect_uri=http%253A%252F%252Flocalhost%253A3000%252Fcb&scope=openid&state=scanstate&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256
  * Node Name: `http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth (client_id,code_challenge,code_challenge_method,redirect_uri,response_type,scope,state)`
  * Method: `GET`
  * Parameter: `Header User-Agent`
  * Attack: `Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)`
  * Evidence: ``
  * Other Info: ``
* URL: http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth%3Fresponse_type=code&client_id=web&redirect_uri=http%253A%252F%252Flocalhost%253A3000%252Fcb&scope=openid&state=scanstate&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256
  * Node Name: `http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth (client_id,code_challenge,code_challenge_method,redirect_uri,response_type,scope,state)`
  * Method: `GET`
  * Parameter: `Header User-Agent`
  * Attack: `Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.0)`
  * Evidence: ``
  * Other Info: ``
* URL: http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth%3Fresponse_type=code&client_id=web&redirect_uri=http%253A%252F%252Flocalhost%253A3000%252Fcb&scope=openid&state=scanstate&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256
  * Node Name: `http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth (client_id,code_challenge,code_challenge_method,redirect_uri,response_type,scope,state)`
  * Method: `GET`
  * Parameter: `Header User-Agent`
  * Attack: `Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)`
  * Evidence: ``
  * Other Info: ``
* URL: http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth%3Fresponse_type=code&client_id=web&redirect_uri=http%253A%252F%252Flocalhost%253A3000%252Fcb&scope=openid&state=scanstate&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256
  * Node Name: `http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth (client_id,code_challenge,code_challenge_method,redirect_uri,response_type,scope,state)`
  * Method: `GET`
  * Parameter: `Header User-Agent`
  * Attack: `Mozilla/5.0 (Windows NT 10.0; Trident/7.0; rv:11.0) like Gecko`
  * Evidence: ``
  * Other Info: ``
* URL: http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth%3Fresponse_type=code&client_id=web&redirect_uri=http%253A%252F%252Flocalhost%253A3000%252Fcb&scope=openid&state=scanstate&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256
  * Node Name: `http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth (client_id,code_challenge,code_challenge_method,redirect_uri,response_type,scope,state)`
  * Method: `GET`
  * Parameter: `Header User-Agent`
  * Attack: `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/75.0.3739.0 Safari/537.36 Edg/75.0.109.0`
  * Evidence: ``
  * Other Info: ``

Instances: Systemic


### Solution



### Reference


* [ https://owasp.org/projects/web-security-testing-guide ](https://owasp.org/projects/web-security-testing-guide)



#### Source ID: 1

### [ User Controllable HTML Element Attribute (Potential XSS) ](https://www.zaproxy.org/docs/alerts/10031/)



##### Informational (Low)

### Description

This check looks at user-supplied input in query string parameters and POST data to identify where certain HTML attribute values might be controlled. This provides hot-spot detection for XSS (cross-site scripting) that will require further review by a security analyst to determine exploitability.

* URL: http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth%3Fresponse_type=code&client_id=web&redirect_uri=http%253A%252F%252Flocalhost%253A3000%252Fcb&scope=openid&state=scanstate&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256
  * Node Name: `http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth (client_id,code_challenge,code_challenge_method,redirect_uri,response_type,scope,state)`
  * Method: `GET`
  * Parameter: `client_id`
  * Attack: ``
  * Evidence: ``
  * Other Info: `User-controlled HTML attribute values were found. Try injecting special characters to see if XSS might be possible. The page at the following URL:

http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth?response_type=code&client_id=web&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcb&scope=openid&state=scanstate&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256

appears to include user input in:
a(n) [input] tag [value] attribute

The user input found was:
client_id=web

The user-controlled value was:
web`
* URL: http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth%3Fresponse_type=code&client_id=web&redirect_uri=http%253A%252F%252Flocalhost%253A3000%252Fcb&scope=openid&state=scanstate&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256
  * Node Name: `http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth (client_id,code_challenge,code_challenge_method,redirect_uri,response_type,scope,state)`
  * Method: `GET`
  * Parameter: `code_challenge`
  * Attack: ``
  * Evidence: ``
  * Other Info: `User-controlled HTML attribute values were found. Try injecting special characters to see if XSS might be possible. The page at the following URL:

http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth?response_type=code&client_id=web&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcb&scope=openid&state=scanstate&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256

appears to include user input in:
a(n) [input] tag [value] attribute

The user input found was:
code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA

The user-controlled value was:
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`
* URL: http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth%3Fresponse_type=code&client_id=web&redirect_uri=http%253A%252F%252Flocalhost%253A3000%252Fcb&scope=openid&state=scanstate&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256
  * Node Name: `http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth (client_id,code_challenge,code_challenge_method,redirect_uri,response_type,scope,state)`
  * Method: `GET`
  * Parameter: `code_challenge_method`
  * Attack: ``
  * Evidence: ``
  * Other Info: `User-controlled HTML attribute values were found. Try injecting special characters to see if XSS might be possible. The page at the following URL:

http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth?response_type=code&client_id=web&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcb&scope=openid&state=scanstate&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256

appears to include user input in:
a(n) [input] tag [value] attribute

The user input found was:
code_challenge_method=S256

The user-controlled value was:
s256`
* URL: http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth%3Fresponse_type=code&client_id=web&redirect_uri=http%253A%252F%252Flocalhost%253A3000%252Fcb&scope=openid&state=scanstate&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256
  * Node Name: `http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth (client_id,code_challenge,code_challenge_method,redirect_uri,response_type,scope,state)`
  * Method: `GET`
  * Parameter: `redirect_uri`
  * Attack: ``
  * Evidence: ``
  * Other Info: `User-controlled HTML attribute values were found. Try injecting special characters to see if XSS might be possible. The page at the following URL:

http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth?response_type=code&client_id=web&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcb&scope=openid&state=scanstate&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256

appears to include user input in:
a(n) [input] tag [value] attribute

The user input found was:
redirect_uri=http://localhost:3000/cb

The user-controlled value was:
http://localhost:3000/cb`
* URL: http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth%3Fresponse_type=code&client_id=web&redirect_uri=http%253A%252F%252Flocalhost%253A3000%252Fcb&scope=openid&state=scanstate&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256
  * Node Name: `http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth (client_id,code_challenge,code_challenge_method,redirect_uri,response_type,scope,state)`
  * Method: `GET`
  * Parameter: `response_type`
  * Attack: ``
  * Evidence: ``
  * Other Info: `User-controlled HTML attribute values were found. Try injecting special characters to see if XSS might be possible. The page at the following URL:

http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth?response_type=code&client_id=web&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcb&scope=openid&state=scanstate&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256

appears to include user input in:
a(n) [input] tag [value] attribute

The user input found was:
response_type=code

The user-controlled value was:
code`
* URL: http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth%3Fresponse_type=code&client_id=web&redirect_uri=http%253A%252F%252Flocalhost%253A3000%252Fcb&scope=openid&state=scanstate&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256
  * Node Name: `http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth (client_id,code_challenge,code_challenge_method,redirect_uri,response_type,scope,state)`
  * Method: `GET`
  * Parameter: `scope`
  * Attack: ``
  * Evidence: ``
  * Other Info: `User-controlled HTML attribute values were found. Try injecting special characters to see if XSS might be possible. The page at the following URL:

http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth?response_type=code&client_id=web&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcb&scope=openid&state=scanstate&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256

appears to include user input in:
a(n) [input] tag [value] attribute

The user input found was:
scope=openid

The user-controlled value was:
openid`
* URL: http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth%3Fresponse_type=code&client_id=web&redirect_uri=http%253A%252F%252Flocalhost%253A3000%252Fcb&scope=openid&state=scanstate&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256
  * Node Name: `http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth (client_id,code_challenge,code_challenge_method,redirect_uri,response_type,scope,state)`
  * Method: `GET`
  * Parameter: `state`
  * Attack: ``
  * Evidence: ``
  * Other Info: `User-controlled HTML attribute values were found. Try injecting special characters to see if XSS might be possible. The page at the following URL:

http://rampart-scan-target:8080/realms/demo/protocol/openid-connect/auth?response_type=code&client_id=web&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcb&scope=openid&state=scanstate&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256

appears to include user input in:
a(n) [input] tag [value] attribute

The user input found was:
state=scanstate

The user-controlled value was:
scanstate`


Instances: 7

### Solution

Validate all input and sanitize output it before writing to any HTML attributes.

### Reference


* [ https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html ](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)


#### CWE Id: [ 20 ](https://cwe.mitre.org/data/definitions/20.html)


#### WASC Id: 20

#### Source ID: 3


