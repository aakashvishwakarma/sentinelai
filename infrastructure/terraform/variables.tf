variable "name" { type=string; default="sentinelai" }
variable "aws_region" { type=string; default="ap-south-1" }
variable "vpc_id" { type=string }
variable "private_subnet_ids" { type=list(string) }
variable "ingress_security_group_id" { type=string }
variable "image_uri" { type=string }
variable "desired_count" { type=number; default=1 }
