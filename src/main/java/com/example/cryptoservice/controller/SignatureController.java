package com.example.cryptoservice.controller;

import com.example.cryptoservice.common.ApiResult;
import com.example.cryptoservice.dto.SignRequest;
import com.example.cryptoservice.dto.SignResponse;
import com.example.cryptoservice.dto.VerifyRequest;
import com.example.cryptoservice.dto.VerifyResponse;
import com.example.cryptoservice.service.SignatureService;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;

@RestController
@RequestMapping("/api/v1/crypto")
public class SignatureController {

    private final SignatureService service;

    public SignatureController(SignatureService service) {
        this.service = service;
    }

    @PostMapping("/sign")
    public ApiResult<SignResponse> sign(@Valid @RequestBody SignRequest request) {
        return ApiResult.ok(service.sign(request));
    }

    @PostMapping("/verify")
    public ApiResult<VerifyResponse> verify(@Valid @RequestBody VerifyRequest request) {
        return ApiResult.ok(service.verify(request));
    }
}
