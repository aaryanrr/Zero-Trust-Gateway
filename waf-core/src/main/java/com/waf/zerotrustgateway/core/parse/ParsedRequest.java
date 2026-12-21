package com.waf.zerotrustgateway.core.parse;

import com.waf.zerotrustgateway.core.http.HttpRequestData;
import java.util.List;

/** A request broken into the variables rules inspect, plus anything odd found on the way. */
public record ParsedRequest(HttpRequestData request, List<Variable> variables, List<ParseFinding> findings) {

    public ParsedRequest {
        variables = List.copyOf(variables);
        findings = List.copyOf(findings);
    }
}
