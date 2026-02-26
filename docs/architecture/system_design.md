# System Design

```mermaid
graph TD
    %% הגדרת רכיבים
    User((User))
    API[Backend API]
    DB[(Database)]
    
    %% זרימת מידע
    User -->|Requests| API
    API -->|Query/Save| DB
    
    %% הגדרת סטייל
    style API fill:#f9f,stroke:#333,stroke-width:2px
```
