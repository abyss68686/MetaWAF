#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Generate data/metawaf/waf_fingerprints.json for MetaWAF.

The fingerprint set is grounded in the public WAF-detection corpus used by
tools such as wafw00f and the Awesome-WAF project, cross-checked and lightly
corrected. Each entry's fields are matched case-insensitively:

  server        : substrings expected in the HTTP 'Server' header
  header_names  : header names whose mere presence indicates the WAF
  header_values : [name, substring] - header 'name' whose value contains substring
  cookies       : substrings expected in any Set-Cookie value
  body          : distinctive substrings expected in a block/response body
  status        : HTTP status codes commonly returned on block

Matching is literal substring (not regex) so the database can never produce a
bad regex at runtime. Header/cookie/server hits are high confidence; a body-only
hit is medium confidence.

Run:  python3 tools/build_fingerprints.py
"""

import json
import os

# name, vendor, dict(server, header_names, header_values, cookies, body, status)
W = []


def waf(name, vendor=None, server=None, header_names=None, header_values=None,
        cookies=None, body=None, status=None, type="waf"):
    W.append({
        "name": name,
        "vendor": vendor,
        "type": type,
        "server": server or [],
        "header_names": header_names or [],
        "header_values": header_values or [],
        "cookies": cookies or [],
        "body": body or [],
        "status": status or [],
    })


# --- A ---------------------------------------------------------------------
waf("360 Web Application Firewall", "Qihoo 360", server=["qianxin-waf"],
    header_names=["X-Powered-By-360WZB", "WZWS-Ray"], body=["wzws-waf-cgi/", "wangshan.360.cn"], status=[493])
waf("aeSecure", "aeSecure", header_names=["aeSecure-code"], body=["aesecure_denied.png"])
waf("Airlock", "Phion/Ergon", cookies=["AL-SESS", "AL_SESS", "AL-LB"],
    body=["server detected a syntax error in your request", "check your request and all parameters"])
waf("AlertLogic", "Alert Logic",
    body=["the page you are looking for cannot be found", "has either been removed, renamed or temporarily unavailable"])
waf("Aliyundun", "Alibaba Cloud", body=["errors.aliyun.com"], status=[405])
waf("Anquanbao", "Anquanbao", header_names=["X-Powered-by-Anquanbao"], body=["/aqb_cc/error/", "hidden_intercept_time"], status=[405])
waf("Anyu", "Anyu", header_names=["WZWS-RAY"], body=["your access has been intercepted by anyu", "anyu- the green channel"])
waf("Approach", "Approach", server=["Approach"], body=["approach web application firewall", "approach infrastructure team"])
waf("Armor Defense", "Armor", body=["this request has been blocked by website protection from armor", "create an armor support ticket"])
waf("ArvanCloud", "ArvanCloud", server=["ArvanCloud"])
waf("ASPA Firewall", "ASPA", server=["ASPA-WAF"], header_names=["ASPA-Cache-Status"])
waf("ASP.NET Generic", "Microsoft", header_names=["X-ASPNET-Version"],
    header_values=[["X-Powered-By", "ASP.NET"]], body=["this generic 403 error means that the authenticated user is not authorized", "error code 0x00000000"])
waf("Astra", "Astra / Czar Securities", cookies=["cz_astra_csrf_cookie"],
    body=["sorry, this is not allowed", "getastra.com/assets/images"])
waf("AWS ELB / WAF", "Amazon Web Services", server=["awselb/2.0"], cookies=["AWSALB", "aws-waf-token"],
    header_names=["X-AMZ-ID", "X-AMZ-REQUEST-ID", "x-amzn-RequestId"], body=["the request could not be satisfied"])

# --- B ---------------------------------------------------------------------
waf("Baidu Yunjiasu", "Baidu", server=["Yunjiasu-nginx", "Yunjiasu"])
waf("Barikode", "Ethic Ninja", body=["barikode", "forbidden access"])
waf("Barracuda", "Barracuda Networks", cookies=["barra_counter_session", "BNI__BARRACUDA", "BNI_persistence"],
    header_names=["barracuda_"], body=["you have been blocked", "you are unable to access this website"])
waf("Bekchy", "Bekchy", header_names=["Bekchy - Access Denied"], body=["bekchy.com/report"])
waf("BinarySec", "BinarySec", server=["BinarySec"], header_names=["X-BinarySec-Via", "X-BinarySec-NoCache"])
waf("BitNinja", "BitNinja", body=["security check by bitninja", "your ip will be removed from bitninja", "visitor anti-robot validation"])
waf("F5 BIG-IP ASM", "F5 Networks", header_names=["X-WA-Info", "X-Cnection"],
    cookies=["BIGipServer", "TS"], body=["the requested url was rejected", "please consult with your administrator", "support id is"])
waf("BlockDos", "BlockDos", server=["BlockDos.net"])
waf("Bluedon IST", "Bluedon", server=["BDWAF"], body=["bluedon web application firewall"])
waf("BulletProof Security Pro", "AITpro", body=["bpsmessage", "click your browser's back button"])

# --- C ---------------------------------------------------------------------
waf("CdnNs Application Gateway", "CdnNs", body=["cdnnswaf application gateway"])
waf("Cerber (WordPress)", "WP Cerber", body=["we're sorry, you are not allowed to proceed", "your request looks suspicious or similar to automated requests from spam posting software"])
waf("Chaitin Safeline", "Chaitin Tech", body=["event_id"])
waf("ChinaCache", "ChinaCache", header_names=["Powered-by-ChinaCache"])
waf("Cisco ACE XML Gateway", "Cisco", server=["ACE XML Gateway"])
waf("Cloudbric", "Cloudbric", body=["malicious code detected", "your request was blocked by cloudbric", "cloudbric.zendesk.com"])
waf("Cloudflare", "Cloudflare Inc.", server=["cloudflare"], header_names=["cf-ray", "cf-cache-status"],
    cookies=["__cfuid=", "__cfduid=", "__cf_bm=", "cf_clearance="],
    body=["attention required!", "cloudflare ray id", "ddos protection by cloudflare", "cloudflare_error_500s_box"], status=[403, 503])
waf("CloudfloorDNS", "CloudfloorDNS", server=["CloudfloorDNS WAF"], body=["cloudfloordns - web application firewall error"])
waf("Amazon CloudFront", "Amazon Web Services", server=["cloudfront"], header_names=["X-Amz-Cf-Id", "X-Amz-Cf-Pop"],
    body=["generated by cloudfront"], status=[403])
waf("Comodo cWatch", "Comodo", server=["Protected by COMODO WAF"])
waf("Corvus AWPG", "Corvus", header_names=["X-Corvus-Challenge"], cookies=["__corvus_ch", "corvus_q_", "corvus_a_"],
    body=["this request was blocked by the site's security rules", "protected by corvus awpg"], status=[403, 429])
waf("CrawlProtect", "Jean-Denis Brun", cookies=["crawlprotect"], body=["crawlprotect", "this site is protected by crawlprotect"])

# --- D ---------------------------------------------------------------------
waf("Deny-All", "Rohde & Schwarz", cookies=["sessioncookie"], body=["condition intercepted"])
waf("Distil Web Protection", "Distil Networks", header_names=["X-Distil-CS"],
    body=["pardon our interruption", "something about your browser made us think that you are a bot"])
waf("DoSArrest Internet Security", "DOSarrest", server=["DOSarrest"], header_names=["X-DIS-Request-ID"])
waf("dotDefender", "Applicure", header_names=["X-dotDefender-denied"], body=["dotdefender blocked your request"])
waf("DynamicWeb Injection Check", "DynamicWeb", header_values=[["X-403-Status-By", "dw-inj-check"]])

# --- E ---------------------------------------------------------------------
waf("e3Learning Security", "e3Learning", server=["e3Learning_WAF"])
waf("EdgeCast", "Verizon / Edgio", body=["please contact the site administrator, and provide the following reference id", "edgecast web application firewall"], status=[400])
waf("Eisoo Cloud Firewall", "Eisoo", server=["EisooWAF"], body=["/eisoo-firewall-block.css", "eisoo inc"])
waf("Expression Engine", "EllisLab", body=["invalid uri", "invalid get request", "invalid data"])

# --- F ---------------------------------------------------------------------
waf("F5 ASM", "F5 Networks", body=["the requested url was rejected. please consult with your administrator"])
waf("FortiWeb", "Fortinet", cookies=["FORTIWAFSID="], body=[".fgd_icon", "server unavailable!", "please visit later"])

# --- G ---------------------------------------------------------------------
waf("GoDaddy Website Firewall", "GoDaddy", body=["access denied - godaddy website firewall"])
waf("Grey Wizard", "Grey Wizard", server=["greywizard"], body=["grey wizard", "we've detected attempted attack"])

# --- H ---------------------------------------------------------------------
waf("Huawei Cloud Firewall", "Huawei", body=["account.hwclouds.com", "hws_security"])
waf("HyperGuard", "art of defence", cookies=["ODSESSION="])

# --- I ---------------------------------------------------------------------
waf("IBM DataPower", "IBM", header_names=["X-Backside-Transport"])
waf("Imperva Incapsula", "Imperva / Thales", header_names=["X-Iinfo"], cookies=["incap_ses", "visid_incap"],
    body=["powered by incapsula", "incapsula incident id", "_incapsula_resource", "subject=waf block page"], status=[403])
waf("Imunify360", "CloudLinux", server=["imunify360-webshield"], body=["powered by imunify360", "protected by imunify360"])
waf("IndusGuard", "Indusface", server=["IF_WAF"], header_names=["X-Version"], body=["further investigation and remediation"])
waf("Ingrest Shield", "Ingrest", header_names=["X-Ingrest-Pow"], cookies=["ingrest_pow", "__Host-ingrest_pow"],
    body=["checking your browser", "access denied"], status=[403, 429, 444])
waf("Instart DX", "Instart", header_names=["X-Instart-Request-ID", "X-Instart-WL", "X-Instart-Cache"],
    body=["the requested url was rejected. please consult with your administrator"])
waf("ISA Server", "Microsoft", body=["the isa server denied the specified uniform resource locator", "contact the server administrator"])

# --- J ---------------------------------------------------------------------
waf("Janusec Application Gateway", "Janusec", body=["janusec", "janusec application gateway"])
waf("Jiasule", "Jiasule", server=["jiasule-WAF"], cookies=["__jsluid=", "jsl_tracking"], body=["static.jiasule.com", "notice-jiasule"])

# --- K ---------------------------------------------------------------------
waf("KeyCDN", "KeyCDN", server=["KeyCDN"])
waf("KnownSec", "KnownSec", body=["ks-waf-error.png"])
waf("KONA Site Defender", "Akamai", server=["AkamaiGHost"])

# --- L ---------------------------------------------------------------------
waf("LiteSpeed", "LiteSpeed Technologies", server=["LiteSpeed"], body=["proudly powered by litespeed web server", "litespeedtech.com/error-page", "access to resource on this server is denied"])

# --- M ---------------------------------------------------------------------
waf("Malcare", "Malcare", body=["blocked because of malicious activities", "firewall powered by malcare"])
waf("MissionControl Application Shield", "Mission Control", server=["Mission Control Application Shield"])
waf("ModSecurity", "Trustwave SpiderLabs", server=["Mod_Security", "NYOB"],
    body=["this error was generated by mod_security", "one or more things in your request were suspicious", "rules of the mod_security module", "modsecurity action"], status=[403, 406])
waf("NAXSI", "NBS System", server=["naxsi/waf"], header_values=[["X-Data-Origin", "naxsi"]],
    body=["this request has been blocked by naxsi", "naxsi blocked information"])

# --- N ---------------------------------------------------------------------
waf("Nemesida", "PentestIt", body=["suspicious activity detected. access to the site is blocked", "nwaf@"])
waf("NetContinuum", "NetContinuum / Barracuda", cookies=["NCI__SessionId="])
waf("Citrix NetScaler AppFirewall", "Citrix", header_names=["nnCoection", "nncoection"],
    cookies=["ns_af=", "citrix_ns_id", "NSC_"])
waf("NevisProxy", "AdNovum", cookies=["Navajo"])
waf("NewDefend", "NewDefend", server=["NewDefend"], body=["newdefend.com/feedback/misinformation/", "/nd_block/"])
waf("Nexusguard", "Nexusguard", body=["speresources.nexusguard.com/wafpage/"])
waf("NinjaFirewall", "NinTechNet", body=["ninjafirewall: 403 forbidden", "for security reasons, it was blocked and logged"], status=[403])
waf("NSFocus", "NSFOCUS", server=["NSFocus"])
waf("NullDDoS", "NullDDoS", server=["NullDDoS System"])

# --- O ---------------------------------------------------------------------
waf("onMessage Shield", "Blackbaud", header_values=[["X-Engine", "onMessage Shield"]],
    body=["this site is protected by an enhanced security system", "blackbaud"])
waf("OpenResty Lua WAF", "OpenResty", server=["openresty"], body=["openresty"], status=[406])

# --- P ---------------------------------------------------------------------
waf("Palo Alto Networks", "Palo Alto Networks", body=["virus/spyware download blocked", "palo alto next generation security platform"])
waf("PentaWAF", "Global Network Services", server=["PentaWAF"], body=["pentawaf"])
waf("PerimeterX", "PerimeterX / HUMAN", body=["perimeterx.com/whywasiblocked"])
waf("pkSecurity IDS", "pkSecurity", body=["pksecuritymodule: security.alert", "a safety critical request was discovered and blocked"])
waf("Positive Technologies AF", "Positive Technologies", body=["forbidden", "request id:"])
waf("PowerCDN", "PowerCDN", header_names=["X-CDN"], header_values=[["X-CDN", "PowerCDN"], ["Via", "powercdn.com"]])
waf("Profense", "Armorlogic", server=["Profense"], cookies=["PLBSID="])
waf("Proventia", "IBM", body=["request does not match proventia rules"])
waf("Puhui", "Puhui", server=["PuhuiWAF"])

# --- Q ---------------------------------------------------------------------
waf("Qiniu CDN", "Qiniu", header_names=["X-Qiniu-CDN"])

# --- R ---------------------------------------------------------------------
waf("Radware AppWall", "Radware", header_names=["X-SL-CompState"],
    body=["unauthorized activity has been detected", "case number", "unauthorized request blocked"])
waf("Reblaze", "Reblaze", server=["Reblaze Secure Web Gateway"], cookies=["rbzid="],
    body=["access denied (403)", "current session has been terminated"])
waf("ASP.NET RequestValidationMode", "Microsoft", body=["asp.net has detected data in the request that is potentially dangerous", "request validation has detected a potentially dangerous client input value", "httprequestvalidationexception"], status=[500])
waf("RSFirewall", "RSJoomla!", body=["com_rsfirewall_403_forbidden", "com_rsfirewall_event"])

# --- S ---------------------------------------------------------------------
waf("Sabre Firewall", "Sabre", body=["dxsupport@sabre.com", "your request has been blocked"], status=[500])
waf("Safe3 Web Firewall", "Safe3", server=["Safe3 Web Firewall"], header_values=[["X-Powered-By", "Safe3WAF"]], body=["safe3waf"])
waf("Safedog", "SafeDog", server=["WAF/2.0", "safedog"], cookies=["safedog-flow-item="])
waf("SecKing", "SecKing", server=["SECKINGWAF", "SECKING"])
waf("SecuPress", "SecuPress", body=["secupress", "block id: bad url contents"], status=[503])
waf("Secure Entry", "United Security Providers", server=["Secure Entry Server"])
waf("SecureIIS", "BeyondTrust", body=["download secureiis personal edition", "eeye.com/secureiis", "secureiis error"])
waf("SecureSphere", "Imperva", body=["contact support for additional information"])
waf("SEnginx", "Neusoft", body=["senginx-robot-mitigation"])
waf("ServerDefender VP", "Port80 Software", header_values=[["X-Pint", "p80"]])
waf("Shadow Daemon", "Zecure", body=["request forbidden by administrative rules"])
waf("Shield Security", "One Dollar Plugin", body=["you were blocked by the shield", "something in the url, form or cookie data wasn't appropriate"])
waf("SiteGround", "SiteGround", body=["the page you are trying to access is restricted due to a security rule"])
waf("SiteGuard", "JP-Secure", body=["powered by siteguard", "the server refuse to browse the page"])
waf("SiteLock TrueShield", "SiteLock", body=["sitelock.com", "sitelock is leader in business website security services", "sitelock-site-verification"])
waf("SonicWall", "Dell SonicWALL", server=["SonicWALL"], body=["this request is blocked by the sonicwall", "web site blocked", "nsa_banner"])
waf("Sophos UTM Web Protection", "Sophos", body=["powered by utm web protection"])
waf("Squarespace", "Squarespace", body=["brick-50"], status=[404])
waf("Squid Proxy IDS", "Squid", server=["squid"], body=["access control configuration prevents your request from being allowed at this time"])
waf("StackPath", "StackPath", body=["you performed an action that triggered the service and blocked your request"])
waf("Stingray", "Riverbed / Pulse Secure", header_names=["X-Mapping"], status=[403, 500])
waf("Sucuri CloudProxy", "Sucuri / GoDaddy", server=["Sucuri", "Cloudproxy"], header_names=["X-Sucuri-ID", "X-Sucuri-Cache"],
    body=["access denied - sucuri website firewall", "sucuri.net/privacy-policy", "sucuri inc"], status=[403])
waf("Synology Cloud WAF", "Synology", body=["synology inc"])

# --- T ---------------------------------------------------------------------
waf("Tencent Cloud WAF", "Tencent", body=["waf.tencent-cloud.com"], status=[405])
waf("Teros / Citrix", "Citrix", cookies=["st8id="])
waf("TrafficShield", "F5 Networks", server=["F5-TrafficShield"], cookies=["ASINFO="])
waf("TransIP Web Firewall", "TransIP", header_names=["X-TransIP-Backend", "X-TransIP-Balancer"])

# --- U ---------------------------------------------------------------------
waf("UCloud UEWaf", "UCloud", server=["uewaf"], body=["/uewaf_deny_pages/", "ucloud.cn"])
waf("URLMaster SecurityCheck", "iFinity/DotNetNuke", header_names=["UrlMaster", "UrlRewriteModule", "SecurityCheck"], status=[400])
waf("URLScan", "Microsoft", body=["rejected-by-urlscan", "module: iis web core"])
waf("USP Secure Entry Server", "United Security Providers", server=["Secure Entry Server"])

# --- V ---------------------------------------------------------------------
waf("Varnish (OWASP)", "OWASP", body=["request rejected by xvarnish-waf"], status=[404])
waf("Varnish CacheWall", "OWASP/Varnish", body=["error 403 naughty, not nice!", "varnish cache server"], status=[403])
waf("Viettel WAF", "Viettel", body=["viettel waf", "cloudrity.com.vn"])
waf("Virusdie", "Virusdie", body=["cdn.virusdie.ru/splash/firewallstop.png", "virusdie.ru", "fw_block"])

# --- W ---------------------------------------------------------------------
waf("Wallarm", "Wallarm Inc.", server=["nginx-wallarm"])
waf("WatchGuard", "WatchGuard", server=["WatchGuard"], body=["request denied by watchguard firewall", "watchguard technologies"])
waf("WebARX", "WebARX Security", body=["this request has been blocked by webarx web application firewall", "/wp-content/plugins/webarx/"])
waf("WebKnight", "AQTRONIX", header_names=["WebKnight"], body=["webknight application firewall alert", "aqtronix webknight"], status=[999])
waf("WebLand", "WebLand", server=["Apache Protected By WebLand WAF"])
waf("WebRay", "WebRay", server=["WebRay-WAF"])
waf("WebSEAL", "IBM", server=["WebSEAL"], body=["this is a webseal error message template file", "webseal server received an invalid http request"])
waf("WebTotem", "WebTotem", body=["the current request was blocked by webtotem"])
waf("West263 CDN", "West263", header_values=[["X-Cache", "WT263CDN"]])
waf("Wordfence", "Defiant Inc.", cookies=["wfvt_", "wordfence_verifiedhuman"],
    body=["generated by wordfence", "a potentially unsafe operation has been detected in your request to this site", "your access to this site has been limited", "this response was generated by wordfence"], status=[403, 503])
waf("WTS-WAF", "WTS", server=["wts"], body=["wts-waf"])

# --- X ---------------------------------------------------------------------
waf("XLabs Security WAF", "XLabs", header_values=[["X-CDN", "XLabs Security"]])
waf("Xuanwudun WAF", "Xuanwudun", body=["admin.dbappwaf.cn"])

# --- Y ---------------------------------------------------------------------
waf("Yunaq Chuangyu", "Yunaq", body=["365cyd.com", "365cyd.net", "cyd-error-help"])
waf("Yundun", "Yundun", server=["YUNDUN"], header_values=[["X-Cache", "YUNDUN"]], body=["blocked by yundun cloud waf", "yundun.com/yd_http_error/"])
waf("Yunsuo", "Yunsuo", cookies=["yunsuo_session"], body=["yunsuologo"])
waf("YxLink", "Yxlink", server=["Yxlink-WAF"], cookies=["yx_ci_session", "yx_language"])

# --- Z ---------------------------------------------------------------------
waf("ZenEdge", "Oracle / ZenEdge", server=["ZENEDGE"], header_names=["X-Zen-Fury"], body=["/__zenedge/assets/"])
waf("Zscaler", "Zscaler", server=["ZScaler"], body=["access denied: accenture policy", "login.zscloud.net", "selected zscaler to protect you from internet threats"])

# --- extra well-known (not always in the base table) -----------------------
waf("Azure Front Door / App Gateway WAF", "Microsoft", server=["Microsoft-Azure-Application-Gateway"],
    header_names=["X-Azure-Ref", "X-MSEdge-Ref"], body=["the requested content cannot be served"], status=[403])
waf("Akamai (generic)", "Akamai Technologies", server=["AkamaiGHost", "AkamaiNetStorage"],
    cookies=["ak_bmsc", "bm_sz", "_abck", "bm_sv"], body=["reference #", "access denied"], status=[403])
waf("Fastly", "Fastly Inc.", server=["Fastly"], header_names=["Fastly-Debug-Digest", "X-Served-By"],
    body=["fastly error", "request blocked"], status=[403])


def main():
    out = {
        "schema": 1,
        "name": "MetaWAF fingerprint database",
        "version": "1.0.0",
        "updated": "2026-12-19",
        "match": "All patterns are matched case-insensitively as literal substrings "
                 "against: server -> Server header; header_names -> presence of that "
                 "response header; header_values -> [name, substring] in that header's "
                 "value; cookies -> any Set-Cookie value; body -> response body; "
                 "status -> block status code. Header/cookie/server hits are high "
                 "confidence, body-only hits are medium.",
        "source": "Grounded in the public wafw00f / Awesome-WAF detection corpus, cross-checked and corrected.",
        "count": len(W),
        "wafs": W,
    }
    dst = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "data", "metawaf", "waf_fingerprints.json")
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    with open(dst, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2, ensure_ascii=False)
    # de-dup sanity
    names = [w["name"] for w in W]
    dupes = {n for n in names if names.count(n) > 1}
    print("Wrote %d WAF fingerprints to %s" % (len(W), dst))
    if dupes:
        print("WARNING: duplicate names: %s" % ", ".join(sorted(dupes)))


if __name__ == "__main__":
    main()
