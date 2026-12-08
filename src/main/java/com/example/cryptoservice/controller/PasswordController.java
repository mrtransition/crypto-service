package com.example.cryptoservice.controller;

import com.example.cryptoservice.common.ApiResult;
import com.example.cryptoservice.dto.PasswordHashRequest;
import com.example.cryptoservice.dto.PasswordHashResponse;
import com.example.cryptoservice.dto.PasswordVerifyRequest;
import com.example.cryptoservice.dto.PasswordVerifyResponse;
import com.example.cryptoservice.service.PasswordService;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;

@RestController
@RequestMapping("/api/v1/crypto")
public class PasswordController {

    private final PasswordService service;

    public PasswordController(PasswordService service) {
        this.service = service;
    }

    @PostMapping("/password/hash")
    public ApiResult<PasswordHashResponse> hash(@Valid @RequestBody PasswordHashRequest request) {
        return ApiResult.ok(service.hash(request));
    }

    @PostMapping("/password/verify")
    public ApiResult<PasswordVerifyResponse> verify(@Valid @RequestBody PasswordVerifyRequest request) {
        return ApiResult.ok(service.verify(request));
    }
}
