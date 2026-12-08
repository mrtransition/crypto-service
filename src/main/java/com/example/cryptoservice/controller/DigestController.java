package com.example.cryptoservice.controller;

import com.example.cryptoservice.common.ApiResult;
import com.example.cryptoservice.dto.DigestRequest;
import com.example.cryptoservice.dto.DigestResponse;
import com.example.cryptoservice.service.DigestService;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;

@RestController
@RequestMapping("/api/v1/crypto")
public class DigestController {

    private final DigestService service;

    public DigestController(DigestService service) {
        this.service = service;
    }

    @PostMapping("/digest")
    public ApiResult<DigestResponse> digest(@Valid @RequestBody DigestRequest request) {
        return ApiResult.ok(service.digest(request));
    }
}
