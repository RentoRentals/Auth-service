package com.rento.platform.auth.service;

import com.rento.platform.foundation.api.ApiException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.UUID;

@Component
public class DealerClient {
    private final RestClient client;

    public DealerClient(@Value("${rento.auth.dealer-url}") String url) {
        var http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
        var factory = new JdkClientHttpRequestFactory(http);
        factory.setReadTimeout(Duration.ofSeconds(5));
        client = RestClient.builder().baseUrl(url).requestFactory(factory).build();
    }

    public record Onboarding(UUID dealerId, UUID applicationId, String status, boolean fleetEnabled,
                             boolean readOnly, boolean customerVisible) {}

    public Onboarding ensureProfile(String token) {
        try {
            var result = client.put().uri("/api/v1/dealer/onboarding")
                    .headers(headers -> headers.setBearerAuth(token)).retrieve().body(Onboarding.class);
            if (result != null && result.dealerId() != null && result.status() != null) {
                return result;
            }
        } catch (HttpClientErrorException.Conflict conflict) {
            throw new ApiException(HttpStatus.CONFLICT, "DEALER_LINK_REQUIRED",
                    "This mobile number is linked to an existing dealer. Contact support to link the account.");
        } catch (RestClientException failure) {
            // The identity is durable. A fresh sign-in safely retries the same PUT.
        }
        throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "DEALER_UNAVAILABLE",
                "Dealer onboarding is unavailable. Sign in again to resume.");
    }
}
