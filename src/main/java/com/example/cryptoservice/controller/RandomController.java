package com.example.cryptoservice.controller;

import com.example.cryptoservice.common.ApiResult;
import com.example.cryptoservice.dto.RandomRequest;
import com.example.cryptoservice.dto.RandomResponse;
import com.example.cryptoservice.service.RandomService;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;

@RestController
@RequestMapping("/api/v1/crypto")
public class RandomController {

    private final RandomService service;

    public RandomController(RandomService service) {
        this.service = service;
    }

    @PostMapping("/random")
    public ApiResult<RandomResponse> random(@Valid @RequestBody RandomRequest request) {
        return ApiResult.ok(service.random(request));
    }
}
