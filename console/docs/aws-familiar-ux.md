# AWS-Familiar UX Without Copying AWS

## Goal

Preserve the mental map an AWS operator already has while simplifying where possible.

## Navigation conventions to preserve

- service finder/search;
- account/tenant and region context visible globally;
- service landing page;
- list → select → resource detail workflow;
- familiar resource names where they are part of the compatibility contract;
- filters/tags/status columns;
- breadcrumbs and cross-links;
- clear create/action flows;
- relationships visible from detail pages.

## Resource detail baseline

Each major resource page should consistently expose:

- identity/ARN/ID;
- state/status;
- configuration;
- related resources;
- monitoring/events;
- tags;
- permitted actions;
- destructive actions separated and explicit.

## Simplify intentionally

Do not copy confusing AWS layout merely for familiarity. Put a simpler workflow in the location an AWS user would expect, and document intentional deviations.
