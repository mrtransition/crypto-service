package com.example.cryptoservice.controller;

import com.example.cryptoservice.common.ApiResult;
import com.example.cryptoservice.dto.AsymmetricDecryptRequest;
import com.example.cryptoservice.dto.AsymmetricDecryptResponse;
import com.example.cryptoservice.dto.AsymmetricEncryptRequest;
import com.example.cryptoservice.dto.AsymmetricEncryptResponse;
import com.example.cryptoservice.service.AsymmetricCryptoService;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;

@RestController
@RequestMapping("/api/v1/crypto/asymmetric")
public class AsymmetricController {

    private final AsymmetricCryptoService service;

    public AsymmetricController(AsymmetricCryptoService service) {
        this.service = service;
    }

    @PostMapping("/encrypt")
    public ApiResult<AsymmetricEncryptResponse> encrypt(@Valid @RequestBody AsymmetricEncryptRequest request) {
        return ApiResult.ok(service.encrypt(request));
    }

    @PostMapping("/decrypt")
    public ApiResult<AsymmetricDecryptResponse> decrypt(@Valid @RequestBody AsymmetricDecryptRequest request) {
        return ApiResult.ok(service.decrypt(request));
    }
}
