-- One database per microservice: neither service can read the other's tables.
CREATE DATABASE auth;
CREATE DATABASE signing;
