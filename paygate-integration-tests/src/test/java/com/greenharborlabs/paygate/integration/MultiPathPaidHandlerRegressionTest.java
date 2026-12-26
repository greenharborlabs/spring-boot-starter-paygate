package com.greenharborlabs.paygate.integration;

import static org.assertj.core.api.Assertions.assertThat;

import com.greenharborlabs.paygate.example.ExampleApplication;
import com.greenharborlabs.paygate.spring.PaymentRequired;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.json.JsonMapper;

/**
 * Regression for paid handlers that map several paths. Every mapped path is challenged and served
 * under its own payment policy instead of failing with 500, and a credential paid for one path
 * cannot be used on another.
 */
@Tag("integration")
@SpringBootTest(
    classes = {ExampleApplication.class, MultiPathPaidHandlerRegressionTest.TestConfig.class},
    webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("test")
@TestPropertySource(
    properties = {
      "paygate.enabled=true",
      "paygate.test-mode=true",
      "paygate.root-key-store=memory",
      "paygate.service-name=example-api",
      "paygate.protocols.mpp.enabled=false",
      "paygate.rate-limit.burst-size=1000"
    })
@DisplayName("Paid handlers mapping several paths")
class MultiPathPaidHandlerRegressionTest {

  private static final Pattern MACAROON_PATTERN = Pattern.compile("macaroon=\\\"([^\\\"]+)\\\"");
  private static final String DIRECT_PATH = "/multi-path/latest";
  private static final String PATTERN_PATH = "/multi-path/records/1";

  @LocalServerPort private int port;

  @BeforeEach
  void resetCounter() {
    TestConfig.RecordsController.CALLS.set(0);
  }

  @ParameterizedTest
  @ValueSource(strings = {DIRECT_PATH, PATTERN_PATH})
  @DisplayName("each mapped path challenges, then serves its own credential")
  void eachMappedPathChallengesAndServes(String path) throws Exception {
    try (var client = HttpClient.newHttpClient()) {
      String auth = payFor(client, path);
      assertThat(TestConfig.RecordsController.CALLS.get()).isZero();

      assertThat(send(client, path, auth).statusCode()).isEqualTo(200);
      assertThat(TestConfig.RecordsController.CALLS.get()).isEqualTo(1);
    }
  }

  @Test
  @DisplayName("a credential paid for one mapped path does not serve another")
  void credentialServesOnlyItsMappedPath() throws Exception {
    try (var client = HttpClient.newHttpClient()) {
      String auth = payFor(client, DIRECT_PATH);

      assertThat(send(client, PATTERN_PATH, auth).statusCode()).isBetween(400, 499);
      assertThat(TestConfig.RecordsController.CALLS.get()).isZero();
    }
  }

  private String payFor(HttpClient client, String path) throws Exception {
    var challenge = send(client, path, null);
    assertThat(challenge.statusCode()).isEqualTo(402);
    String header =
        challenge.headers().allValues("WWW-Authenticate").stream()
            .filter(v -> v.startsWith("L402"))
            .findFirst()
            .orElseThrow();
    var matcher = MACAROON_PATTERN.matcher(header);
    assertThat(matcher.find()).isTrue();
    var body = JsonMapper.builder().build().readValue(challenge.body(), Map.class);
    return "L402 " + matcher.group(1) + ":" + body.get("test_preimage");
  }

  private HttpResponse<String> send(HttpClient client, String path, String auth) throws Exception {
    var builder = HttpRequest.newBuilder().uri(URI.create("http://localhost:" + port + path));
    if (auth != null) {
      builder.header("Authorization", auth);
    }
    return client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
  }

  @TestConfiguration
  static class TestConfig {
    @RestController
    static class RecordsController {
      static final AtomicInteger CALLS = new AtomicInteger();

      @PaymentRequired(priceSats = 10)
      @GetMapping({DIRECT_PATH, "/multi-path/records/{id}"})
      Map<String, String> read() {
        CALLS.incrementAndGet();
        return Map.of("status", "served");
      }
    }
  }
}
