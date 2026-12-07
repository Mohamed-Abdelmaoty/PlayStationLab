
#include <stdio.h>
#include <string.h>

void process_input(const char *input)
{
    char buffer[64];

    snprintf(buffer, sizeof(buffer), "%s", input);

    printf("Input: %s\n", buffer);
}

int main(int argc, char *argv[])
{
    if (argc > 1)
    {
        process_input(argv[1]);
    }
    else
    {
        process_input("PlayStationLab");
    }

    return 0;
}
