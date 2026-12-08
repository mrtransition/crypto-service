package com.example.cryptoservice.controller;

import com.example.cryptoservice.common.ApiResult;
import com.example.cryptoservice.dto.HmacRequest;
import com.example.cryptoservice.dto.HmacResponse;
import com.example.cryptoservice.service.HmacService;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;

@RestController
@RequestMapping("/api/v1/crypto")
public class HmacController {

    private final HmacService service;

    public HmacController(HmacService service) {
        this.service = service;
    }

    @PostMapping("/hmac")
    public ApiResult<HmacResponse> hmac(@Valid @RequestBody HmacRequest request) {
        return ApiResult.ok(service.hmac(request));
    }
}
