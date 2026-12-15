/*
 * LXTools Certificate Lifecycle - iControl LX worker (v1.0.0)
 * Authored by Markus Jupe - for lab / debug use only
 *
 * Endpoint: /mgmt/shared/lxtools/cert-lifecycle
 *   GET    -> package info, openssl version and Applications LX registration status
 *   POST   -> {action:"verify", cert:"/Common/a.crt", chain:"/Common/b.crt"|"",
 *              trust:"/Common/ca-bundle.crt", purpose:"sslserver"|"sslclient"|""}
 *             Runs openssl on the device against the filestore copies of the
 *             certificate objects and returns parsed certificate details and the
 *             verify results (trust path and chain-only check).
 *   DELETE -> removes the Applications LX entry (run before UNINSTALL)
 *
 * The worker never changes the BIG-IP configuration and never reads
 * private keys. File paths are never taken from the request: the worker looks
 * up the object by its full path via iControl REST and only uses the returned
 * cachePath if it lies inside the certificate filestore.
 */
"use strict";

var fs = require("fs");
var childProcess = require("child_process");
var url = require("url");

var VERSION = "1.0.0";
var BLOCK_NAME = "LXTools Certificate Lifecycle";
var PRESENTATION = "https://localhost/iapps/lxtools-cert-lifecycle/index.html";
var NOOP_PROCESSOR = "https://localhost/mgmt/shared/iapp/processors/noop";
var FILESTORE = /^\/config\/filestore\/files_d\/[A-Za-z0-9._\-]+_d\/certificate_d\/[^\/]+$/;
var FULLPATH = /^\/[A-Za-z0-9._\-]{1,64}(\/[A-Za-z0-9._\-]{1,128}){1,3}$/;
var PEM = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;
var MAX_CERTS = 50;
var EXEC_OPTS = { timeout: 15000, maxBuffer: 1024 * 1024 };

function CertLifecycleWorker() {
    this.state = { blockId: null, blockError: null, openssl: null };
}

CertLifecycleWorker.prototype.WORKER_URI_PATH = "shared/lxtools/cert-lifecycle";
CertLifecycleWorker.prototype.isPublic = true;

/* ---------------------------- helpers ---------------------------- */
CertLifecycleWorker.prototype.localUri = function (p) {
    if (this.restHelper && typeof this.restHelper.makeRestjavadUri === "function") {
        return this.restHelper.makeRestjavadUri(p);
    }
    return require("url").parse("http://localhost:8100/mgmt" + p);
};

/* GET against the local iControl REST (restjavad), path may carry a query string */
CertLifecycleWorker.prototype.restGet = function (p) {
    var i = p.indexOf("?"), uri = this.localUri(i < 0 ? p : p.slice(0, i));
    if (i >= 0) { uri = url.parse(url.format(uri) + p.slice(i)); }
    return this.restRequestSender.sendGet(this.op(uri)).then(function (resp) { return resp.getBody(); });
};

CertLifecycleWorker.prototype.op = function (uri, body) {
    var o = this.restOperationFactory.createRestOperationInstance().setUri(uri);
    if (typeof o.setIsSetBasicAuthHeader === "function") { o.setIsSetBasicAuthHeader(true); }
    if (typeof o.setIdentifiedDeviceRequest === "function") { o.setIdentifiedDeviceRequest(true); }
    if (typeof o.setReferer === "function" && this.getUri) { o.setReferer(this.getUri().href); }
    if (body !== undefined) { o.setContentType("application/json").setBody(body); }
    return o;
};

CertLifecycleWorker.prototype.findBlocks = function () {
    return this.restRequestSender.sendGet(this.op(this.localUri("/shared/iapp/blocks"))).then(function (resp) {
        var b = resp.getBody() || {};
        return (b.items || []).filter(function (i) { return i.name === BLOCK_NAME; });
    });
};

CertLifecycleWorker.prototype.registerBlock = function () {
    var self = this;
    return this.findBlocks().then(function (found) {
        if (found.length) {
            self.state.blockId = found[0].id;
            self.logger.info("[cert-lifecycle] Applications LX entry exists: " + found[0].id);
            return null;
        }
        var block = {
            name: BLOCK_NAME,
            state: "BOUND",
            configurationProcessorReference: { link: NOOP_PROCESSOR },
            presentationHtmlReference: { link: PRESENTATION },
            inputProperties: [],
            dataProperties: []
        };
        return self.restRequestSender.sendPost(self.op(self.localUri("/shared/iapp/blocks"), block)).then(function (resp) {
            var b = resp.getBody() || {};
            self.state.blockId = b.id || null;
            self.logger.info("[cert-lifecycle] Applications LX entry registered: " + self.state.blockId);
        });
    }).then(null, function (err) {
        self.state.blockError = errText(err);
        self.logger.warning("[cert-lifecycle] could not register Applications LX entry: " + self.state.blockError);
    });
};

function errText(err) { return String(err && err.message ? err.message : err); }

function opensslBin() {
    return fs.existsSync("/usr/bin/openssl") ? "/usr/bin/openssl" : "openssl";
}

/* run openssl without a shell; resolves {code, out} and never rejects */
function runOpenssl(args, stdin) {
    return new Promise(function (resolve) {
        var child = childProcess.execFile(opensslBin(), args, EXEC_OPTS, function (err, stdout, stderr) {
            var code = err ? (typeof err.code === "number" ? err.code : 1) : 0;
            resolve({ code: code, out: String(stdout || "") + String(stderr || "") });
        });
        if (stdin !== undefined && child.stdin) { child.stdin.end(stdin); }
    });
}

function line(out, re) { var m = re.exec(out); return m ? m[1].trim() : ""; }

/* parse one PEM certificate with openssl x509 */
function inspectPem(pem) {
    return runOpenssl(["x509", "-noout", "-nameopt", "RFC2253", "-subject", "-issuer",
        "-startdate", "-enddate", "-serial", "-fingerprint", "-sha256", "-text"], pem).then(function (r) {
        if (r.code !== 0) { return { error: r.out.substring(0, 500) }; }
        var o = r.out;
        var san = /X509v3 Subject Alternative Name:[^\n]*\n\s*([^\n]+)/.exec(o);
        var bc = /X509v3 Basic Constraints:[^\n]*\n\s*([^\n]+)/.exec(o);
        return {
            subject: line(o, /^subject\s*=\s*(.*)$/m),
            issuer: line(o, /^issuer\s*=\s*(.*)$/m),
            notBefore: line(o, /^notBefore\s*=\s*(.*)$/m),
            notAfter: line(o, /^notAfter\s*=\s*(.*)$/m),
            serial: line(o, /^serial\s*=\s*(.*)$/m),
            sha256: line(o, /^sha256 Fingerprint\s*=\s*(.*)$/mi),
            sigAlg: line(o, /Signature Algorithm:\s*([^\n]+)/),
            keyBits: line(o, /Public-Key:\s*\((\d+) bit\)/),
            keyAlg: line(o, /Public Key Algorithm:\s*([^\n]+)/),
            san: san ? san[1].trim() : "",
            basicConstraints: bc ? bc[1].trim() : ""
        };
    });
}

function toUriPath(fullPath) { return fullPath.replace(/\//g, "~"); }

/* look up a certificate object and return its filestore path */
CertLifecycleWorker.prototype.cachePathOf = function (fullPath) {
    if (!FULLPATH.test(fullPath) || fullPath.split("/").some(function (s) { return s === "." || s === ".."; })) {
        return Promise.reject(new Error("invalid object path: " + fullPath));
    }
    var uri = this.localUri("/tm/sys/file/ssl-cert/" + toUriPath(fullPath));
    return this.restRequestSender.sendGet(this.op(uri)).then(function (resp) {
        var b = resp.getBody() || {};
        var p = String(b.cachePath || "");
        if (!FILESTORE.test(p) || p.indexOf("..") >= 0) {
            throw new Error("no filestore copy found for " + fullPath);
        }
        if (!fs.existsSync(p)) { throw new Error("filestore file missing for " + fullPath); }
        return p;
    }, function (err) {
        throw new Error("object not found: " + fullPath + " (" + errText(err) + ")");
    });
};

function readPems(path) {
    var txt = fs.readFileSync(path, "utf8");
    return (txt.match(PEM) || []).slice(0, MAX_CERTS);
}

function inspectAll(pems) {
    var out = [], chain = Promise.resolve();
    pems.forEach(function (p) {
        chain = chain.then(function () { return inspectPem(p); }).then(function (r) { out.push(r); });
    });
    return chain.then(function () { return out; });
}

CertLifecycleWorker.prototype.verify = function (req) {
    var self = this;
    var certFp = String(req.cert || ""), chainFp = String(req.chain || ""), trustFp = String(req.trust || "/Common/ca-bundle.crt");
    var purpose = { sslserver: "sslserver", sslclient: "sslclient" }[String(req.purpose || "")] || "";
    if (chainFp === "none") { chainFp = ""; }
    var res = { cert: certFp, chain: chainFp || null, trust: trustFp, purpose: purpose || null, ts: new Date().toISOString() };
    var paths = {};

    return self.cachePathOf(certFp).then(function (p) { paths.cert = p; })
        .then(function () { return chainFp ? self.cachePathOf(chainFp).then(function (p) { paths.chain = p; }) : null; })
        .then(function () { return self.cachePathOf(trustFp).then(function (p) { paths.trust = p; }); })
        .then(function () {
            var leafPems = readPems(paths.cert);
            if (!leafPems.length) { throw new Error("certificate file contains no PEM certificate"); }
            res.leafFileCount = leafPems.length;
            return inspectAll([leafPems[0]]).then(function (l) { res.leaf = l[0]; });
        })
        .then(function () {
            if (!paths.chain) { res.chainCerts = []; return null; }
            return inspectAll(readPems(paths.chain)).then(function (c) { res.chainCerts = c; });
        })
        .then(function () {
            /* 1) full path to a trust anchor in the selected trust bundle */
            var a = ["verify", "-CAfile", paths.trust];
            if (purpose) { a.push("-purpose", purpose); }
            if (paths.chain) { a.push("-untrusted", paths.chain); }
            a.push(paths.cert);
            return runOpenssl(a).then(function (r) {
                res.trustVerify = { ok: r.code === 0 && /: OK\s*$/m.test(r.out), output: clip(r.out, paths) };
            });
        })
        .then(function () {
            /* 2) chain-only: is the leaf signed by a certificate of the configured chain? */
            if (!paths.chain) { return null; }
            return runOpenssl(["verify", "-partial_chain", "-CAfile", paths.chain, paths.cert]).then(function (r) {
                res.chainVerify = { ok: r.code === 0 && /: OK\s*$/m.test(r.out), output: clip(r.out, paths) };
            });
        })
        .then(function () { return runOpenssl(["version"]); })
        .then(function (v) { res.openssl = v.out.trim(); return res; });
};

/* replace filestore paths in openssl output by the object names */
function clip(out, paths) {
    var s = String(out || "");
    Object.keys(paths).forEach(function (k) { s = s.split(paths[k]).join("<" + k + ">"); });
    return s.substring(0, 2000);
}

/* --------------------------- lifecycle --------------------------- */
CertLifecycleWorker.prototype.onStart = function (success) {
    this.logger.info("[cert-lifecycle] worker started, version " + VERSION);
    success();
};

CertLifecycleWorker.prototype.onStartCompleted = function (success) {
    var self = this;
    setTimeout(function () { self.registerBlock(); }, 5000);
    runOpenssl(["version"]).then(function (r) { self.state.openssl = r.code === 0 ? r.out.trim() : null; });
    success();
};

/* ---------------------------- handlers --------------------------- */

CertLifecycleWorker.prototype.onGet = function (restOperation) {
    restOperation.setBody({
        name: "cert-lifecycle",
        version: VERSION,
        verify: !!this.state.openssl,
        openssl: this.state.openssl,
        applicationsLx: { blockId: this.state.blockId, error: this.state.blockError }
    });
    this.completeRestOperation(restOperation);
};

CertLifecycleWorker.prototype.onPost = function (restOperation) {
    var self = this, body = restOperation.getBody() || {};
    if (body.action !== "verify") {
        restOperation.setStatusCode(400);
        restOperation.setBody({ code: 400, message: "unsupported action" });
        self.completeRestOperation(restOperation);
        return;
    }
    self.verify(body).then(function (res) {
        self.logger.info("[cert-lifecycle] verify " + res.cert + " trust=" + (res.trustVerify && res.trustVerify.ok) +
            (res.chainVerify ? " chain=" + res.chainVerify.ok : ""));
        restOperation.setBody(res);
        self.completeRestOperation(restOperation);
    }, function (err) {
        restOperation.setStatusCode(400);
        restOperation.setBody({ code: 400, message: errText(err) });
        self.completeRestOperation(restOperation);
    });
};

CertLifecycleWorker.prototype.onDelete = function (restOperation) {
    var self = this;
    this.findBlocks().then(function (found) {
        var chain = Promise.resolve();
        found.forEach(function (b) {
            chain = chain.then(function () {
                return self.restRequestSender.sendDelete(self.op(self.localUri("/shared/iapp/blocks/" + b.id)));
            });
        });
        return chain.then(function () { return found.length; });
    }).then(function (n) {
        self.state.blockId = null;
        self.logger.info("[cert-lifecycle] removed " + n + " Applications LX entr(y/ies)");
        restOperation.setBody({ code: 200, removed: n });
        self.completeRestOperation(restOperation);
    }, function (err) {
        restOperation.setStatusCode(500);
        restOperation.setBody({ code: 500, message: errText(err) });
        self.completeRestOperation(restOperation);
    });
};

module.exports = CertLifecycleWorker;
