# AWS deployment — implementation plan

The included Terraform folder is intentionally a deployment design scaffold, not a complete production stack. Before applying in an account, add your VPC, private subnets, ingress security group, image URI, TLS ingress/load balancer, secret management, durable audit storage, alarms, backups, and egress restrictions. Review all plans in a non-production account.

Suggested target: private ECS Fargate service, ECR image scanning, CloudWatch logs, task execution role, task role scoped to required Bedrock actions, Secrets Manager, private networking and authenticated ALB/API Gateway. Configure Bedrock model access and region separately. Never put AWS access keys in source control.
