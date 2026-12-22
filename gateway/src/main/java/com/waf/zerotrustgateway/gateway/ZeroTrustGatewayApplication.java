package com.waf.zerotrustgateway.gateway;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

/** Data plane: every request to a protected backend passes through this gateway's WAF pipeline. */
@SpringBootApplication
@ConfigurationPropertiesScan
public class ZeroTrustGatewayApplication {

    public static void main(String[] args) {
        SpringApplication.run(ZeroTrustGatewayApplication.class, args);
    }
}
