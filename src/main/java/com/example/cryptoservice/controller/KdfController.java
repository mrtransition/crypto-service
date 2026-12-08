package com.example.cryptoservice.controller;

import com.example.cryptoservice.common.ApiResult;
import com.example.cryptoservice.dto.KdfRequest;
import com.example.cryptoservice.dto.KdfResponse;
import com.example.cryptoservice.service.KdfService;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;

@RestController
@RequestMapping("/api/v1/crypto")
public class KdfController {

    private final KdfService service;

    public KdfController(KdfService service) {
        this.service = service;
    }

    @PostMapping("/kdf")
    public ApiResult<KdfResponse> derive(@Valid @RequestBody KdfRequest request) {
        return ApiResult.ok(service.derive(request));
    }
}
