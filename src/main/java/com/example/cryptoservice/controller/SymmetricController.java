package com.example.cryptoservice.controller;

import com.example.cryptoservice.common.ApiResult;
import com.example.cryptoservice.dto.SymmetricDecryptRequest;
import com.example.cryptoservice.dto.SymmetricDecryptResponse;
import com.example.cryptoservice.dto.SymmetricEncryptRequest;
import com.example.cryptoservice.dto.SymmetricEncryptResponse;
import com.example.cryptoservice.service.SymmetricCryptoService;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;

@RestController
@RequestMapping("/api/v1/crypto/symmetric")
public class SymmetricController {

    private final SymmetricCryptoService service;

    public SymmetricController(SymmetricCryptoService service) {
        this.service = service;
    }

    @PostMapping("/encrypt")
    public ApiResult<SymmetricEncryptResponse> encrypt(@Valid @RequestBody SymmetricEncryptRequest request) {
        return ApiResult.ok(service.encrypt(request));
    }

    @PostMapping("/decrypt")
    public ApiResult<SymmetricDecryptResponse> decrypt(@Valid @RequestBody SymmetricDecryptRequest request) {
        return ApiResult.ok(service.decrypt(request));
    }
}
