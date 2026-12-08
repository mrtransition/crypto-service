package com.example.cryptoservice.controller;

import com.example.cryptoservice.common.ApiResult;
import com.example.cryptoservice.crypto.CryptoKey;
import com.example.cryptoservice.crypto.KeyInfo;
import com.example.cryptoservice.crypto.KeyRegistry;
import com.example.cryptoservice.crypto.KeyType;
import com.example.cryptoservice.dto.GenerateKeyRequest;
import com.example.cryptoservice.dto.ImportKeyRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;
import java.util.List;

@RestController
@RequestMapping("/api/v1/keys")
public class KeyController {

    private final KeyRegistry keyRegistry;

    public KeyController(KeyRegistry keyRegistry) {
        this.keyRegistry = keyRegistry;
    }

    @GetMapping
    public ApiResult<List<KeyInfo>> list() {
        return ApiResult.ok(keyRegistry.list());
    }

    @GetMapping("/{id}")
    public ApiResult<KeyInfo> get(@PathVariable String id) {
        return ApiResult.ok(keyRegistry.getInfo(id));
    }

    @PostMapping
    public ApiResult<KeyInfo> generate(@Valid @RequestBody GenerateKeyRequest request) {
        CryptoKey key = keyRegistry.generate(request.getId(), KeyType.from(request.getType()), request.getSize());
        return ApiResult.ok(new KeyInfo(key));
    }

    @PostMapping("/import")
    public ApiResult<KeyInfo> importKey(@Valid @RequestBody ImportKeyRequest request) {
        CryptoKey key = keyRegistry.importKey(request.getId(), KeyType.from(request.getType()),
                request.getSecret(), request.getPrivateKey(), request.getPublicKey());
        return ApiResult.ok(new KeyInfo(key));
    }
}
