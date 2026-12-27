package com.greenharborlabs.paygate.example;

import static org.assertj.core.api.Assertions.assertThatCode;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Applications run the LND backend on Spring Boot's managed protobuf-java, not the version the LND
 * module was generated with. Generated classes refuse to initialize on an older runtime, so this
 * fails when {@code protobufVersion} in the root build gets ahead of Spring Boot.
 */
class LndProtobufRuntimeCompatibilityTest {

  @ParameterizedTest
  @ValueSource(strings = {"lnrpc.Lnrpc", "lnrpc.LightningGrpc"})
  @DisplayName("LND generated classes initialize on the application's Protobuf runtime")
  void lndGeneratedClassesInitialize(String className) {
    assertThatCode(() -> Class.forName(className)).doesNotThrowAnyException();
  }
}
