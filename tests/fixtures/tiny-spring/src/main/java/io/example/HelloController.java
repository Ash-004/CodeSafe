package io.example;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class HelloController {

    private final Greeter greeter;

    public HelloController(Greeter greeter) {
        this.greeter = greeter;
    }

    @GetMapping("/hello")
    public String hello(String name) {
        return greeter.greet(name);
    }

    @PostMapping("/echo")
    public String echo(String body) {
        return body;
    }
}
