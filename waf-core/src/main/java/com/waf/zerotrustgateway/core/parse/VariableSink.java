package com.waf.zerotrustgateway.core.parse;

import java.util.ArrayList;
import java.util.List;

/** Collects variables and findings, enforcing the argument limit as values arrive. */
final class VariableSink {

    private final List<Variable> variables = new ArrayList<>();
    private final List<ParseFinding> findings = new ArrayList<>();
    private final int maxArgs;
    private int args;
    private boolean argLimitReported;

    VariableSink(int maxArgs) {
        this.maxArgs = maxArgs;
    }

    void add(VariableCollection collection, String name, String value) {
        variables.add(new Variable(collection, name, value));
    }

    /** Adds a parameter value and its name. Returns false once the argument limit is reached. */
    boolean addArg(String name, String value) {
        if (args >= maxArgs) {
            if (!argLimitReported) {
                argLimitReported = true;
                finding(ParseFinding.Kind.LIMIT_EXCEEDED, "more than " + maxArgs + " arguments");
            }
            return false;
        }
        args++;
        variables.add(new Variable(VariableCollection.ARGS, name, value));
        variables.add(new Variable(VariableCollection.ARGS_NAMES, name, name));
        return true;
    }

    /** Adds a parameter value whose name was already recorded (JSON keys). */
    boolean addArgValueOnly(String name, String value) {
        if (args >= maxArgs) {
            if (!argLimitReported) {
                argLimitReported = true;
                finding(ParseFinding.Kind.LIMIT_EXCEEDED, "more than " + maxArgs + " arguments");
            }
            return false;
        }
        args++;
        variables.add(new Variable(VariableCollection.ARGS, name, value));
        return true;
    }

    void finding(ParseFinding.Kind kind, String detail) {
        findings.add(new ParseFinding(kind, detail));
    }

    List<Variable> variables() {
        return variables;
    }

    List<ParseFinding> findings() {
        return findings;
    }
}
