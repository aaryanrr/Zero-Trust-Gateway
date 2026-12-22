package com.waf.zerotrustgateway.core.positive;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.waf.zerotrustgateway.core.http.HttpRequestData;
import org.junit.jupiter.api.Test;

class OpenApiValidatorTest {

    static final String SPEC = """
            openapi: 3.0.3
            info: {title: Shop, version: "1"}
            servers: [{url: "https://shop.example/api/v1"}]
            paths:
              /supplements:
                get:
                  parameters:
                    - {name: name, in: query, schema: {type: string, maxLength: 40}}
                    - {name: limit, in: query, schema: {type: integer, minimum: 1, maximum: 100}}
              /supplements/{id}:
                parameters:
                  - {name: id, in: path, required: true, schema: {type: integer}}
                get: {}
              /supplements/featured:
                get: {}
              /supplements/reviews:
                post:
                  requestBody:
                    required: true
                    content:
                      application/json:
                        schema: {$ref: "#/components/schemas/Review"}
            components:
              schemas:
                Review:
                  type: object
                  required: [review, rating]
                  additionalProperties: false
                  properties:
                    review: {type: string, minLength: 1, maxLength: 500}
                    rating: {type: integer, minimum: 1, maximum: 5}
                    tags: {type: array, maxItems: 3, items: {type: string, enum: [taste, value, quality]}}
            """;

    final OpenApiValidator validator = OpenApiValidator.load(SPEC, null);

    @Test
    void acceptsRequestsThatFitTheSpec() {
        assertThat(validator.validate(get("/api/v1/supplements", "name=vitamin%20c&limit=10"))).isEmpty();
        assertThat(validator.validate(get("/api/v1/supplements/42", null))).isEmpty();
        assertThat(validator.validate(get("/api/v1/supplements/featured", null))).isEmpty();
        assertThat(validator.validate(post("/api/v1/supplements/reviews", "application/json; charset=utf-8",
                "{\"review\":\"Good\",\"rating\":5,\"tags\":[\"taste\"]}"))).isEmpty();
    }

    @Test
    void rejectsUnknownPathsAndMethods() {
        assertThat(validator.validate(get("/api/v1/admin", null))).singleElement().asString().contains("not in the API");
        assertThat(validator.validate(get("/other", null))).singleElement().asString().contains("outside the API base path");
        assertThat(validator.validate(post("/api/v1/supplements", "application/json", "{}")))
                .singleElement().asString().contains("Method POST is not allowed");
    }

    @Test
    void checksParameters() {
        assertThat(validator.validate(get("/api/v1/supplements/abc", null))).singleElement().asString().contains("integer");
        assertThat(validator.validate(get("/api/v1/supplements", "limit=1000"))).singleElement().asString().contains("maximum");
        assertThat(validator.validate(get("/api/v1/supplements", "name=" + "a".repeat(41)))).singleElement().asString().contains("longer");
    }

    @Test
    void checksBodies() {
        assertThat(validator.validate(post("/api/v1/supplements/reviews", "application/json", "")))
                .singleElement().asString().contains("Missing required request body");
        assertThat(validator.validate(post("/api/v1/supplements/reviews", "text/plain", "hi")))
                .singleElement().asString().contains("not accepted");
        assertThat(validator.validate(post("/api/v1/supplements/reviews", "application/json", "{bad")))
                .singleElement().asString().contains("not valid JSON");
        assertThat(validator.validate(post("/api/v1/supplements/reviews", "application/json",
                "{\"review\":\"x\",\"rating\":9,\"isAdmin\":true,\"tags\":[\"free\"]}")))
                .containsExactlyInAnyOrder("body.rating is above the maximum 5", "body.isAdmin is not an allowed property",
                        "body.tags[0] must be one of [taste, value, quality]");
        assertThat(validator.validate(post("/api/v1/supplements/reviews", "application/json", "{\"review\":\"x\"}")))
                .containsExactly("body.rating is required");
        assertThat(validator.validate(post("/api/v1/supplements/reviews", "application/json", "[1]")))
                .singleElement().asString().contains("must be object");
    }

    @Test
    void refusesUnsupportedDocuments() {
        assertThatThrownBy(() -> OpenApiValidator.load("swagger: '2.0'\npaths: {}", null))
                .hasMessageContaining("OpenAPI 3");
    }

    private static HttpRequestData get(String path, String query) {
        return HttpRequestData.builder("GET", path).query(query).header("Host", "shop.example").build();
    }

    private static HttpRequestData post(String path, String type, String body) {
        HttpRequestData.Builder b = HttpRequestData.builder("POST", path).header("Host", "shop.example");
        return body.isEmpty() ? b.header("Content-Type", type).build() : b.body(type, body).build();
    }
}
