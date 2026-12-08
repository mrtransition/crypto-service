package com.example.cryptoservice.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springdoc.core.GroupedOpenApi;

@Configuration
public class OpenApiConfig {

    @Bean
    public GroupedOpenApi cryptoApi() {
        return GroupedOpenApi.builder()
                .group("crypto-service")
                .pathsToMatch("/api/**")
                .build();
    }
}
