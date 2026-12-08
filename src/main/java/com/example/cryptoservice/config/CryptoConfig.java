package com.example.cryptoservice.config;

import com.example.cryptoservice.crypto.CryptoProviders;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;

import javax.annotation.PostConstruct;

@Configuration
@EnableConfigurationProperties(CryptoProperties.class)
public class CryptoConfig {

    @PostConstruct
    public void init() {
        CryptoProviders.ensureInstalled();
    }
}
