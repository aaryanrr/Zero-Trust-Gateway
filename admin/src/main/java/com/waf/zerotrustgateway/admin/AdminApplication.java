package com.waf.zerotrustgateway.admin;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

/**
 * Control plane: the admin API and UI. It listens on loopback only and is meant to be published
 * through your own nginx. It never sits in the request path, so traffic keeps flowing if it stops.
 */
@SpringBootApplication
@ConfigurationPropertiesScan
public class AdminApplication {

    public static void main(String[] args) {
        SpringApplication.run(AdminApplication.class, args);
    }
}
