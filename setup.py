from setuptools import setup

setup(
    name='mitm6',
    version='0.3.0',
    description='Pwning IPv4 via IPv6',
    license='GPLv2',
    python_requires='>=3.7',
    classifiers=[
        'Intended Audience :: Information Technology',
        'Framework :: Twisted',
        'License :: OSI Approved :: GNU General Public License v2 (GPLv2)',
        'Programming Language :: Python :: 3',
        'Programming Language :: Python :: 3 :: Only',
    ],
    author='Dirk-jan Mollema / Fox-IT',
    author_email='dirkjan.mollema@fox-it.com',
    url='https://github.com/dirkjanm/mitm6/',
    packages=['mitm6'],
    install_requires=['scapy>=2.4', 'twisted'],
    entry_points={
        'console_scripts': ['mitm6=mitm6.mitm6:main']
    },
)
