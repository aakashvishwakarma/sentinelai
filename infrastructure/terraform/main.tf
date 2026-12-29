provider "aws" { region = var.aws_region }
resource "aws_ecr_repository" "api" {
  name = "${var.name}-api"
  image_tag_mutability = "IMMUTABLE"
  image_scanning_configuration { scan_on_push = true }
  encryption_configuration { encryption_type = "AES256" }
}
resource "aws_cloudwatch_log_group" "api" { name = "/${var.name}/api"; retention_in_days = 30 }
resource "aws_ecs_cluster" "main" { name = "${var.name}-cluster" }
resource "aws_iam_role" "execution" {
  name = "${var.name}-execution"
  assume_role_policy = jsonencode({Version="2012-10-17",Statement=[{Effect="Allow",Principal={Service="ecs-tasks.amazonaws.com"},Action="sts:AssumeRole"}]})
}
resource "aws_iam_role_policy_attachment" "execution" {
  role = aws_iam_role.execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}
resource "aws_ecs_task_definition" "api" {
  family = "${var.name}-api"
  requires_compatibilities = ["FARGATE"]
  network_mode = "awsvpc"
  cpu = 256
  memory = 512
  execution_role_arn = aws_iam_role.execution.arn
  container_definitions = jsonencode([{name="sentinelai",image=var.image_uri,essential=true,readonlyRootFilesystem=true,portMappings=[{containerPort=8000,protocol="tcp"}],logConfiguration={logDriver="awslogs",options={awslogs-group=aws_cloudwatch_log_group.api.name,awslogs-region=var.aws_region,awslogs-stream-prefix="ecs"}}}])
}
resource "aws_security_group" "task" {
  name = "${var.name}-task"
  description = "API ingress from caller-supplied ingress security group"
  vpc_id = var.vpc_id
  ingress { from_port=8000; to_port=8000; protocol="tcp"; security_groups=[var.ingress_security_group_id] }
  egress { from_port=443; to_port=443; protocol="tcp"; cidr_blocks=["0.0.0.0/0"] }
}
resource "aws_ecs_service" "api" {
  name = "${var.name}-api"
  cluster = aws_ecs_cluster.main.id
  task_definition = aws_ecs_task_definition.api.arn
  desired_count = var.desired_count
  launch_type = "FARGATE"
  network_configuration { subnets=var.private_subnet_ids; security_groups=[aws_security_group.task.id]; assign_public_ip=false }
  depends_on = [aws_iam_role_policy_attachment.execution]
}
