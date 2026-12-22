package com.waf.zerotrustgateway.gateway.bot;

/**
 * The interstitial page. Plain JavaScript SHA-256 (no WebCrypto, so it also works on plain-HTTP
 * origins), run in small slices so the page stays responsive, then a form post to the endpoint.
 */
final class ChallengePage {

    private ChallengePage() {
    }

    static String html(String challenge, int difficulty, String returnTo, String scriptNonce, String requestId) {
        return """
                <!doctype html>
                <html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
                <meta name="robots" content="noindex"><title>Checking your browser…</title>
                <style nonce="%4$s">body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;display:flex;min-height:90vh;align-items:center;justify-content:center;color:#191919;background:#f9f9f9;margin:0}
                main{max-width:28rem;padding:2rem;text-align:center}.bar{height:4px;background:#e7e7e7;border-radius:2px;overflow:hidden;margin:1.5rem 0}
                .bar i{display:block;height:100%%;width:30%%;background:#257de0;animation:s 1.2s infinite ease-in-out}@keyframes s{0%%{margin-left:-30%%}100%%{margin-left:100%%}}
                h1{font-size:1.3rem}small{color:#666}@media (prefers-color-scheme:dark){body{background:#0b0b0b;color:#efefef}.bar{background:#303030}small{color:#9c9c9c}}</style></head>
                <body><main><h1>Checking your browser…</h1><div class="bar"><i></i></div>
                <p>This takes a moment and happens once per hour.</p><noscript><p><strong>Please enable JavaScript to continue.</strong></p></noscript>
                <small>Request id %5$s</small>
                <form id="f" method="post" action="%6$s"><input type="hidden" name="challenge" value="%1$s"><input type="hidden" name="nonce" id="n"><input type="hidden" name="return" value="%3$s"></form></main>
                <script nonce="%4$s">(function(){var K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
                function h(s){var b=[],i,j;for(i=0;i<s.length;i++)b.push(s.charCodeAt(i)&255);var l=b.length*8;b.push(128);while(b.length%%64!=56)b.push(0);for(i=7;i>=0;i--)b.push(i>3?0:(l>>>(i*8))&255);
                var H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19],w=new Array(64);
                for(i=0;i<b.length;i+=64){for(j=0;j<16;j++)w[j]=(b[i+4*j]<<24)|(b[i+4*j+1]<<16)|(b[i+4*j+2]<<8)|b[i+4*j+3];
                for(j=16;j<64;j++){var x=w[j-15],y=w[j-2];w[j]=(((x>>>7|x<<25)^(x>>>18|x<<14)^(x>>>3))+w[j-16]+((y>>>17|y<<15)^(y>>>19|y<<13)^(y>>>10))+w[j-7])|0;}
                var a=H[0],c=H[1],d=H[2],e=H[3],f=H[4],g=H[5],k=H[6],m=H[7];
                for(j=0;j<64;j++){var t1=(m+((f>>>6|f<<26)^(f>>>11|f<<21)^(f>>>25|f<<7))+((f&g)^(~f&k))+K[j]+w[j])|0,t2=(((a>>>2|a<<30)^(a>>>13|a<<19)^(a>>>22|a<<10))+((a&c)^(a&d)^(c&d)))|0;m=k;k=g;g=f;f=(e+t1)|0;e=d;d=c;c=a;a=(t1+t2)|0;}
                H[0]=(H[0]+a)|0;H[1]=(H[1]+c)|0;H[2]=(H[2]+d)|0;H[3]=(H[3]+e)|0;H[4]=(H[4]+f)|0;H[5]=(H[5]+g)|0;H[6]=(H[6]+k)|0;H[7]=(H[7]+m)|0;}return H;}
                function z(H){var n=0;for(var i=0;i<8;i++){if(H[i]===0){n+=32;continue;}return n+Math.clz32(H[i]);}return n;}
                var C="%1$s",D=%2$d,N=0;function run(){var end=Date.now()+40;while(Date.now()<end){for(var r=0;r<500;r++,N++){if(z(h(C+":"+N.toString(36)))>=D){document.getElementById("n").value=N.toString(36);document.getElementById("f").submit();return;}}}setTimeout(run,0);}run();})();</script>
                </body></html>
                """.formatted(challenge, difficulty, escape(returnTo), scriptNonce, requestId, ChallengeService.ENDPOINT);
    }

    static String failed(String requestId) {
        return """
                <!doctype html><html lang="en"><head><meta charset="utf-8"><title>Verification failed</title></head>
                <body style="font-family:system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1rem">
                <h1 style="font-size:1.3rem">Verification failed</h1><p>The check took too long or could not be verified.
                <a href="/">Try again</a>.</p><small>Request id %s</small></body></html>
                """.formatted(requestId);
    }

    /** returnTo is validated as a local path; this guards the attribute anyway. */
    private static String escape(String s) {
        return s.replace("&", "&amp;").replace("\"", "&quot;").replace("<", "&lt;").replace(">", "&gt;");
    }
}
