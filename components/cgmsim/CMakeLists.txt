idf_component_register(
    SRCS src/cgm.c src/person.c src/air.c
    INCLUDE_DIRS include
    PRIV_REQUIRES dashpod mbedtls
)
