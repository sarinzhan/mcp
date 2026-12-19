package kg.beeline.dockermcp;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class DockerMcpApplication {

    public static void main(String[] args) {
        SpringApplication.run(DockerMcpApplication.class, args);
    }
}
