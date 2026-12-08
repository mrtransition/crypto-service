package com.example.cryptoservice.controller;

import com.example.cryptoservice.common.ApiResult;
import com.example.cryptoservice.dto.EnvelopeCreateRequest;
import com.example.cryptoservice.dto.EnvelopeCreateResponse;
import com.example.cryptoservice.dto.EnvelopeOpenRequest;
import com.example.cryptoservice.dto.EnvelopeOpenResponse;
import com.example.cryptoservice.service.EnvelopeService;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;

@RestController
@RequestMapping("/api/v1/crypto/envelope")
public class EnvelopeController {

    private final EnvelopeService service;

    public EnvelopeController(EnvelopeService service) {
        this.service = service;
    }

    @PostMapping("/create")
    public ApiResult<EnvelopeCreateResponse> create(@Valid @RequestBody EnvelopeCreateRequest request) {
        return ApiResult.ok(service.create(request));
    }

    @PostMapping("/open")
    public ApiResult<EnvelopeOpenResponse> open(@Valid @RequestBody EnvelopeOpenRequest request) {
        return ApiResult.ok(service.open(request));
    }
}
