from django.core.management.base import BaseCommand
from analyzer.models import User

class Command(BaseCommand):
    help = 'Creates demo users for testing'

    def handle(self, *args, **kwargs):
        # Create admin user
        if not User.objects.filter(username='admin').exists():
            User.objects.create_user(
                username='admin',
                email='admin@phishingsoc.com',
                password='admin123',
                role='admin',
                is_staff=True,
                is_superuser=True
            )
            self.stdout.write(self.style.SUCCESS('✓ Admin user created (username: admin, password: admin123)'))
        
        # Create analyst user
        if not User.objects.filter(username='analyst').exists():
            User.objects.create_user(
                username='analyst',
                email='analyst@phishingsoc.com',
                password='analyst123',
                role='analyst'
            )
            self.stdout.write(self.style.SUCCESS('✓ Analyst user created (username: analyst, password: analyst123)'))
        
        self.stdout.write(self.style.SUCCESS('\nDemo users ready!'))
